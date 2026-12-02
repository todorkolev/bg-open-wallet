package bg.openwallet.wallet

import android.app.Application
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.EstablishedMdocSession
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.wallet.proximity.CameraQrEngagementScanner
import bg.openwallet.wallet.proximity.EngagementUriParser
import bg.openwallet.wallet.proximity.Iso18013BleFramer
import bg.openwallet.wallet.proximity.Iso18013BlePeripheralTransport
import bg.openwallet.wallet.proximity.Iso18013NdefApduProcessor
import bg.openwallet.wallet.proximity.Iso18013NdefHandoverBuilder
import bg.openwallet.wallet.proximity.Iso18013NfcHandoverService
import bg.openwallet.wallet.proximity.MdocDeviceRequestParser
import bg.openwallet.wallet.proximity.ParsedEngagementUri
import bg.openwallet.wallet.proximity.ProximityRadioController
import bg.openwallet.wallet.proximity.PureKotlinQrDecoder
import bg.openwallet.wallet.proximity.RadioChannelStatus
import bg.openwallet.wallet.storage.AesGcmWalletCipher
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ProximityAndPidBatchTest {
    @Test
    fun bleFramerChunksAndReassemblesAcrossMtus() {
        val payload = ByteArray(1537) { ((it * 31) and 0xFF).toByte() }
        for (mtu in listOf(23, 185, 512)) {
            val chunks = Iso18013BleFramer.chunk(payload, mtu)
            assertTrue("Expected multiple chunks for MTU=$mtu", chunks.size >= 3)
            val maxFrameSize = minOf(mtu - 3, Iso18013BleFramer.MAX_ATT_PAYLOAD)
            for (index in chunks.indices) {
                val frame = chunks[index]
                assertTrue("Frame exceeded MTU-3 ($maxFrameSize) for MTU=$mtu", frame.size in 2..maxFrameSize)
                val expectedMarker = if (index == chunks.lastIndex) Iso18013BleFramer.CHUNK_LAST else Iso18013BleFramer.CHUNK_MORE
                assertEquals(expectedMarker, frame[0])
            }

            val reassembler = Iso18013BleFramer.Reassembler()
            var assembled: ByteArray? = null
            for (index in chunks.indices) {
                val result = reassembler.append(chunks[index])
                if (index < chunks.lastIndex) {
                    assertNull(result)
                } else {
                    assembled = result
                }
            }
            assertArrayEquals(payload, assembled)
        }
    }

    @Test
    fun bleFramerRejectsOversizedEmptyAndMalformedFrames() {
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013BleFramer.chunk(ByteArray(0), 512)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013BleFramer.chunk(ByteArray(Iso18013BleFramer.MAX_MESSAGE_BYTES + 1), 512)
        }
        assertThrows(IllegalArgumentException::class.java) {
            Iso18013BleFramer.chunk(byteArrayOf(1, 2, 3), 22)
        }

        val reassembler = Iso18013BleFramer.Reassembler()
        assertThrows(IllegalArgumentException::class.java) { reassembler.append(ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { reassembler.append(byteArrayOf(0x00)) }
        assertThrows(IllegalArgumentException::class.java) { reassembler.append(byteArrayOf(0x02, 0x41)) }

        val smallReassembler = Iso18013BleFramer.Reassembler(maxBytes = 10)
        assertNull(smallReassembler.append(byteArrayOf(Iso18013BleFramer.CHUNK_MORE, 1, 2, 3, 4, 5, 6)))
        assertThrows(IllegalArgumentException::class.java) {
            smallReassembler.append(byteArrayOf(Iso18013BleFramer.CHUNK_LAST, 7, 8, 9, 10, 11))
        }
    }

    @Test
    fun bleIdentDerivationMatchesHkdfSha256() {
        val eDeviceKeyBytes = ByteArray(65) { (it + 5).toByte() }
        val ident = Iso18013BleFramer.deriveBleIdent(eDeviceKeyBytes)
        assertEquals(16, ident.size)

        fun hmac(key: ByteArray, data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(data)
        }
        val expectedPrk = hmac(ByteArray(32), eDeviceKeyBytes)
        val expectedOkm = hmac(expectedPrk, "BLEIdent".toByteArray(Charsets.UTF_8) + byteArrayOf(0x01))
        assertArrayEquals(expectedOkm.copyOf(16), ident)

        assertThrows(IllegalArgumentException::class.java) {
            Iso18013BleFramer.deriveBleIdent(ByteArray(0))
        }
    }

    @Test
    fun nfcType4TagApduSequenceServesHandoverSelectAndRejectsUnknownAid() {
        val serviceUuid = UUID.fromString("45EFEF74-2B2C-4837-A9A3-B0E1D05A6917")
        val engagementCbor = byteArrayOf(0xA3.toByte(), 0x00, 0x63, 0x31, 0x2E, 0x30, 0x01, 0x44, 0x01, 0x02, 0x03, 0x04)
        val ndefMessage = Iso18013NdefHandoverBuilder.buildHandoverSelectNdefMessage(serviceUuid, engagementCbor)
        val processor = Iso18013NdefApduProcessor(ndefMessage)

        // Unknown AID -> 6A82
        val badAidSelect = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05, 0x00)
        assertArrayEquals(Iso18013NdefApduProcessor.SW_FILE_NOT_FOUND, processor.processCommandApdu(badAidSelect))

        // READ BINARY before SELECT -> 6985
        assertArrayEquals(
            Iso18013NdefApduProcessor.SW_CONDITIONS_NOT_SATISFIED,
            processor.processCommandApdu(byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, 0x0F)),
        )

        // SELECT NDEF Application AID (D2760000850101) -> 9000
        val selectAid = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, 0x07) + Iso18013NdefApduProcessor.NDEF_APP_AID + byteArrayOf(0x00)
        assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, processor.processCommandApdu(selectAid))

        // SELECT CC File (E103) -> 9000
        val selectCc = byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x0C, 0x02, 0xE1.toByte(), 0x03)
        assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, processor.processCommandApdu(selectCc))

        // READ BINARY CC -> 15-byte Capability Container + 9000
        val ccResp = processor.processCommandApdu(byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, 0x0F))
        assertEquals(17, ccResp.size)
        assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, ccResp.copyOfRange(15, 17))
        assertArrayEquals(Iso18013NdefApduProcessor.CAPABILITY_CONTAINER, ccResp.copyOf(15))

        // SELECT NDEF File (E104) -> 9000
        val selectNdef = byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x0C, 0x02, 0xE1.toByte(), 0x04)
        assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, processor.processCommandApdu(selectNdef))

        // READ BINARY NLEN (2 bytes) -> length of ndefMessage + 9000
        val nlenResp = processor.processCommandApdu(byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, 0x02))
        assertEquals(4, nlenResp.size)
        assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, nlenResp.copyOfRange(2, 4))
        val ndefLen = ((nlenResp[0].toInt() and 0xFF) shl 8) or (nlenResp[1].toInt() and 0xFF)
        assertEquals(ndefMessage.size, ndefLen)

        // READ BINARY NDEF payload -> full Handover Select NDEF message + 9000
        val bodyResp = processor.processCommandApdu(byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x02, ndefLen.toByte()))
        assertEquals(ndefLen + 2, bodyResp.size)
        assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, bodyResp.copyOfRange(ndefLen, ndefLen + 2))
        val readNdef = bodyResp.copyOf(ndefLen)
        assertArrayEquals(ndefMessage, readNdef)

        val ascii = String(readNdef, Charsets.ISO_8859_1)
        assertTrue(ascii.contains("Hs"))
        assertTrue(ascii.contains("application/vnd.bluetooth.le.oob"))
        assertTrue(ascii.contains("iso.org:18013:deviceengagement"))
    }

    @Test
    fun engagementUriParserValidatesMdocAndOpenId4VpPayloads() {
        val sampleCbor = byteArrayOf(0xA2.toByte(), 0x00, 0x63, 0x31, 0x2E, 0x30)
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(sampleCbor)
        val parsedMdoc = EngagementUriParser.parse("mdoc:$encoded") as ParsedEngagementUri.MdocDeviceEngagement
        assertArrayEquals(sampleCbor, parsedMdoc.cborBytes)

        val vpUri = "openid4vp://?client_id=x509_san_dns%3Averifier.example.bg&request_uri=https%3A%2F%2Fverifier.example.bg%2Freq%2F123"
        val parsedVp = EngagementUriParser.parse(vpUri) as ParsedEngagementUri.OpenId4VpRequest
        assertEquals("x509_san_dns:verifier.example.bg", parsedVp.clientId)
        assertEquals("https://verifier.example.bg/req/123", parsedVp.requestUri)
        assertNull(parsedVp.requestJwt)

        val vpInline = EngagementUriParser.parse("openid4vp://?client_id=rp.example.bg&request=aaa.bbb.ccc")
            as ParsedEngagementUri.OpenId4VpRequest
        assertEquals("aaa.bbb.ccc", vpInline.requestJwt)

        for (invalid in listOf(
            "",
            "mdoc:",
            "mdoc:not+valid/base64=",
            "openid4vp://",
            "openid4vp://?request_uri=https%3A%2F%2Fverifier.example.bg%2Freq",
            "openid4vp://?client_id=rp&request_uri=http%3A%2F%2Fverifier.example.bg%2Freq",
            "openid4vp://?client_id=rp&request=not-a-jws",
            "https://verifier.example.bg/direct",
        )) {
            assertThrows(invalid, IllegalArgumentException::class.java) {
                EngagementUriParser.parse(invalid)
            }
        }
    }

    @Test
    fun pidBatchPoolEnforcesSingleUseZeroReuseAndReplenishmentThreshold() {
        val pool = PidBatchPool(lowWaterMark = 3)
        assertEquals(0, pool.remainingCount)
        assertTrue(pool.needsReplenishment)
        assertThrows(PidBatchExhaustedException::class.java) {
            pool.consumeNextForPresentation()
        }

        val initialBatch = (1..5).map { idx ->
            SingleUsePidInstance(
                instanceId = "pid-inst-$idx",
                keyAlias = "bgow.pid.key.$idx",
                statusIndex = idx * 10,
                encodedCredential = "pid-credential-$idx".toByteArray(),
            )
        }
        assertEquals(5, pool.addBatch(initialBatch))
        assertEquals(5, pool.remainingCount)
        assertFalse(pool.needsReplenishment)

        val first = pool.consumeNextForPresentation()
        assertEquals("pid-inst-1", first.instanceId)
        assertTrue(pool.isConsumed("pid-inst-1"))
        assertEquals(4, pool.remainingCount)
        assertEquals(1, pool.consumedCount)
        assertFalse(pool.needsReplenishment)

        // Second consume brings remaining to 3 -> triggers replenishment low-water mark!
        val second = pool.consumeNextForPresentation()
        assertEquals("pid-inst-2", second.instanceId)
        assertEquals(3, pool.remainingCount)
        assertTrue(pool.needsReplenishment)

        // Cannot re-add an already consumed instanceId or keyAlias
        assertThrows(IllegalArgumentException::class.java) {
            pool.addBatch(listOf(first.instance))
        }
        assertThrows(IllegalArgumentException::class.java) {
            pool.addBatch(
                listOf(
                    SingleUsePidInstance(
                        instanceId = "pid-inst-fresh",
                        keyAlias = first.keyAlias,
                        statusIndex = 999,
                        encodedCredential = byteArrayOf(1, 2, 3),
                    ),
                ),
            )
        }
        first.close()
        second.close()

        // Consume remaining 3 instances and verify exhaustion
        val consumedIds = mutableSetOf(first.instanceId, second.instanceId)
        repeat(3) {
            pool.consumeNextForPresentation().use { next ->
                assertNotNull(next)
                assertTrue("Duplicate instance returned: ${next.instanceId}", consumedIds.add(next.instanceId))
            }
        }
        assertEquals(5, consumedIds.size)
        assertEquals(0, pool.remainingCount)
        assertEquals(5, pool.consumedCount)
        assertThrows(PidBatchExhaustedException::class.java) {
            pool.consumeNextForPresentation()
        }

        // Refill with fresh unlinkable batch clears replenishment trigger
        val refillBatch = (6..10).map { idx ->
            SingleUsePidInstance(
                instanceId = "pid-inst-$idx",
                keyAlias = "bgow.pid.key.$idx",
                statusIndex = idx * 10,
                encodedCredential = "pid-credential-$idx".toByteArray(),
            )
        }
        assertEquals(5, pool.addBatch(refillBatch))
        assertEquals(5, pool.remainingCount)
        assertFalse(pool.needsReplenishment)
    }

    @Test
    fun proximityRadioControllerBindsAndClearsNfcHandoverGracefullyWithoutHardware() {
        val controller = ProximityRadioController(Application())
        val engagement = WalletOwnedMdocEngagement.start()

        assertFalse(Iso18013NfcHandoverService.hasActiveHandover())
        controller.startPresentation(engagement, hasBlePermissions = false)
        assertTrue(Iso18013NfcHandoverService.hasActiveHandover())
        assertEquals(RadioChannelStatus.PERMISSION_REQUIRED, controller.state.value.bleStatus)

        controller.startPresentation(engagement, hasBlePermissions = true)
        assertTrue(Iso18013NfcHandoverService.hasActiveHandover())
        assertEquals(RadioChannelStatus.UNAVAILABLE, controller.state.value.bleStatus)

        controller.startQrScan(hasCameraPermission = false) {}
        assertEquals(RadioChannelStatus.PERMISSION_REQUIRED, controller.state.value.cameraStatus)

        controller.stopAll()
        assertFalse(Iso18013NfcHandoverService.hasActiveHandover())
        assertEquals(RadioChannelStatus.IDLE, controller.state.value.bleStatus)
        assertEquals(RadioChannelStatus.IDLE, controller.state.value.nfcStatus)
        assertEquals(RadioChannelStatus.IDLE, controller.state.value.cameraStatus)
    }

    @Test
    fun walletEngagementExposesTag24EDeviceKeyBytesForIso18013BleIdentAndNfcHandover() {
        val engagement = WalletOwnedMdocEngagement.start()
        val eDeviceKey = engagement.eDeviceKeyBytes
        assertTrue(eDeviceKey.size > 4)
        assertEquals(0xD8.toByte(), eDeviceKey[0])
        assertEquals(0x18.toByte(), eDeviceKey[1])
        assertEquals(2, (eDeviceKey[2].toInt() and 0xFF) ushr 5) // CBOR byte string

        val identFromKey = Iso18013BleFramer.deriveBleIdent(eDeviceKey)
        assertEquals(16, identFromKey.size)
        // Must differ from SPKI-derived ident (previous bug)
        val wrongSpkiIdent = Iso18013BleFramer.deriveBleIdent(engagement.walletSessionPublicKey.encoded)
        assertFalse(identFromKey.contentEquals(wrongSpkiIdent))

        // ISO/IEC 18013-5 §9.1.5.1 NFC static handover changes SessionTranscript vs QR null handover
        val readerKey = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val hsNdef = Iso18013NdefHandoverBuilder.buildHandoverSelectNdefMessage(
            UUID.fromString(engagement.bleServiceUuid),
            engagement.encodedDeviceEngagement,
        )
        val nfcHandover = WalletOwnedMdocEngagement.nfcStaticHandover(hsNdef)
        val nfcSession = engagement.establish(readerKey.public, nfcHandover)
        nfcSession.use { session ->
            assertTrue(session.sessionTranscript.size > hsNdef.size)
        }
    }

    @Test
    fun blePeripheralPacesMultiChunkNotificationsAndClearsOnErrorOrDisconnect() {
        val errors = mutableListOf<Throwable>()
        val transport = Iso18013BlePeripheralTransport(
            context = Application(),
            serviceUuid = UUID.randomUUID(),
            identValue = ByteArray(16) { it.toByte() },
            listener = object : Iso18013BlePeripheralTransport.Listener {
                override fun onSessionStarted(device: BluetoothDevice) {}
                override fun onMessageReceived(device: BluetoothDevice, payload: ByteArray) {}
                override fun onSessionEnded(device: BluetoothDevice?) {}
                override fun onTransportError(error: Throwable) { errors += error }
            },
        )

        val payload = ByteArray(70) { (it + 1).toByte() }
        val sentChunks = mutableListOf<ByteArray>()
        assertTrue(transport.enqueueAndPace("AA:BB:CC:DD:EE:FF", payload, mtu = 23) { chunk ->
            sentChunks += chunk.copyOf()
            true
        })
        // Only the head chunk is dispatched immediately while remaining chunks stay queued
        assertEquals(1, sentChunks.size)
        assertTrue(transport.isNotificationInFlight())
        assertTrue(transport.outgoingQueueSize() >= 3)

        // Drain via onNotificationSent(GATT_SUCCESS)
        while (transport.isNotificationInFlight()) {
            transport.handleNotificationSent("AA:BB:CC:DD:EE:FF", BluetoothGatt.GATT_SUCCESS) { chunk ->
                sentChunks += chunk.copyOf()
                true
            }
        }
        assertEquals(0, transport.outgoingQueueSize())
        assertTrue(errors.isEmpty())

        val reassembler = Iso18013BleFramer.Reassembler()
        var assembled: ByteArray? = null
        for (chunk in sentChunks) {
            assembled = reassembler.append(chunk)
        }
        assertArrayEquals(payload, assembled)

        // GATT failure clears queue, resets in-flight, and notifies listener.onTransportError
        assertTrue(transport.enqueueAndPace("AA:BB:CC:DD:EE:FF", payload, mtu = 23) { true })
        assertTrue(transport.outgoingQueueSize() > 0)
        transport.handleNotificationSent("AA:BB:CC:DD:EE:FF", BluetoothGatt.GATT_FAILURE) { true }
        assertEquals(0, transport.outgoingQueueSize())
        assertFalse(transport.isNotificationInFlight())
        assertEquals(1, errors.size)

        // Disconnect / stop clears pending queue and resets notificationInFlight
        assertTrue(transport.enqueueAndPace("AA:BB:CC:DD:EE:FF", payload, mtu = 23) { true })
        assertTrue(transport.outgoingQueueSize() > 0)
        transport.resetOutgoingForDisconnect()
        assertEquals(0, transport.outgoingQueueSize())
        assertFalse(transport.isNotificationInFlight())
    }

    @Test
    fun nfcApduProcessorSupportsExtendedLeAndRejectsShortEfAndTrailingGarbage() {
        val serviceUuid = UUID.fromString("45EFEF74-2B2C-4837-A9A3-B0E1D05A6917")
        val engagementCbor = ByteArray(310) { (it and 0xFF).toByte() }
        val ndefMessage = Iso18013NdefHandoverBuilder.buildHandoverSelectNdefMessage(serviceUuid, engagementCbor)
        assertTrue("Need >255 byte NDEF to exercise extended Le", ndefMessage.size > 255)
        val processor = Iso18013NdefApduProcessor(ndefMessage)

        // Trailing garbage on SELECT -> SW_WRONG_LENGTH (6700)
        val selectAidWithGarbage = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, 0x07) +
            Iso18013NdefApduProcessor.NDEF_APP_AID + byteArrayOf(0x00, 0x99.toByte())
        assertArrayEquals(Iso18013NdefApduProcessor.SW_WRONG_LENGTH, processor.processCommandApdu(selectAidWithGarbage))

        // Valid SELECT AID + SELECT NDEF
        val selectAid = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, 0x07) + Iso18013NdefApduProcessor.NDEF_APP_AID
        assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, processor.processCommandApdu(selectAid))
        val selectNdef = byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x0C, 0x02, 0xE1.toByte(), 0x04)
        assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, processor.processCommandApdu(selectNdef))

        // Short-EF bit (P1 bit 7 = 1) -> SW_WRONG_P1P2 (6A86)
        assertArrayEquals(
            Iso18013NdefApduProcessor.SW_WRONG_P1P2,
            processor.processCommandApdu(byteArrayOf(0x00, 0xB0.toByte(), 0x80.toByte(), 0x00, 0x02)),
        )

        // Extended Le READ BINARY (00 B0 00 02 00 Hi Lo) reads full >255 byte NDEF in one APDU
        val extLeHi = ((ndefMessage.size ushr 8) and 0xFF).toByte()
        val extLeLo = (ndefMessage.size and 0xFF).toByte()
        val extResp = processor.processCommandApdu(
            byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x02, 0x00, extLeHi, extLeLo),
        )
        assertEquals(ndefMessage.size + 2, extResp.size)
        assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, extResp.copyOfRange(ndefMessage.size, ndefMessage.size + 2))
        assertArrayEquals(ndefMessage, extResp.copyOf(ndefMessage.size))
    }

    @Test
    fun cameraQrScannerExtractsPaddedLumaAndDecodesEngagementQrMatrix() {
        val engagement = WalletOwnedMdocEngagement.start()
        val modules = EngagementQr.encode(engagement.qrUri)
        val scale = 4
        val quiet = 4
        val width = (modules.size + quiet * 2) * scale
        val height = width
        val rowStride = width + 32 // Simulate GPU/camera row stride padding!
        val padded = ByteArray(rowStride * height) { 0x7F.toByte() }
        for (y in 0 until height) {
            for (x in 0 until width) {
                val mx = x / scale - quiet
                val my = y / scale - quiet
                val isDark = mx in modules.indices && my in modules.indices && modules[my][mx]
                padded[y * rowStride + x] = if (isDark) 0x10.toByte() else 0xF0.toByte()
            }
        }
        val packed = CameraQrEngagementScanner.extractPackedLuma(
            buffer = ByteBuffer.wrap(padded),
            width = width,
            height = height,
            rowStride = rowStride,
            pixelStride = 1,
        )
        assertEquals(width * height, packed.size)
        val decoded = PureKotlinQrDecoder.decode(packed, width, height)
        assertEquals(engagement.qrUri, decoded)
    }

    @Test
    fun pidBatchPoolFiltersExpiredPersistsBurnListAcrossRestartsAndDestroysKeyAliases() {
        val key = SecretKeySpec(ByteArray(32) { (it + 3).toByte() }, "AES")
        var sealedBytes: ByteArray? = null
        fun makeStore() = EncryptedPidBatchPoolStore(
            EncryptedWalletStorage({ sealedBytes?.copyOf() }, { sealedBytes = it.copyOf() }, AesGcmWalletCipher(key)),
        )
        val destroyedAliases = mutableListOf<String>()
        val now = Instant.parse("2026-12-01T12:00:00Z")

        val pool1 = PidBatchPool(
            lowWaterMark = 1,
            store = makeStore(),
            onDestroyKeyAlias = { destroyedAliases += it },
        )
        pool1.addBatch(
            listOf(
                SingleUsePidInstance("pid-expired", "alias-expired", 1, "expired-cred".toByteArray(), now.minusSeconds(10)),
                SingleUsePidInstance("pid-valid-1", "alias-valid-1", 2, "valid-cred-1".toByteArray(), now.plusSeconds(3600)),
                SingleUsePidInstance("pid-valid-2", "alias-valid-2", 3, "valid-cred-2".toByteArray(), now.plusSeconds(3600)),
            ),
        )

        // Scoped withNextForPresentation destroys skipped expired alias immediately, keeps selected
        // keyAlias alive DURING the signing block, persists burn-list BEFORE the block, and destroys
        // selected keyAlias + zeroes bytes in finally AFTER the block completes.
        var capturedInstance: SingleUsePidInstance? = null
        val signedId = pool1.withNextForPresentation(now) { active ->
            capturedInstance = active
            assertEquals("pid-valid-1", active.instanceId)
            // Skipped expired alias was already destroyed, while active keyAlias is STILL usable for signing!
            assertEquals(listOf("alias-expired"), destroyedAliases)
            assertTrue("Burn-list must already be persisted before signing block", pool1.isConsumed("pid-valid-1"))
            assertTrue(active.encodedCredential.any { it != 0.toByte() })
            active.instanceId
        }
        assertEquals("pid-valid-1", signedId)
        assertEquals(listOf("alias-expired", "alias-valid-1"), destroyedAliases)
        assertTrue(
            "Credential bytes must be zeroed after withNextForPresentation",
            requireNotNull(capturedInstance).encodedCredential.all { it == 0.toByte() },
        )
        assertEquals(1, pool1.remainingCount)

        // Simulate process restart with a fresh PidBatchPool instance backed by the same encrypted store
        val pool2 = PidBatchPool(lowWaterMark = 1, store = makeStore(), onDestroyKeyAlias = { destroyedAliases += it })
        assertEquals(1, pool2.remainingCount)
        assertTrue(pool2.isConsumed("pid-expired"))
        assertTrue(pool2.isConsumed("pid-valid-1"))
        // Cannot replay spent PID after restart
        assertThrows(IllegalArgumentException::class.java) {
            pool2.addBatch(
                listOf(
                    SingleUsePidInstance("pid-valid-1", "alias-replay", 99, "cred".toByteArray(), now.plusSeconds(3600)),
                ),
            )
        }
        pool2.consumeNextForPresentation(now).use { lease ->
            assertEquals("pid-valid-2", lease.instanceId)
            assertEquals(listOf("alias-expired", "alias-valid-1"), destroyedAliases)
        }
        assertEquals(listOf("alias-expired", "alias-valid-1", "alias-valid-2"), destroyedAliases)
    }

    @Test
    fun proximityRadioControllerHandlesIncomingSessionEstablishmentAndReplies() {
        val controller = ProximityRadioController(Application())
        val engagement = WalletOwnedMdocEngagement.start()
        controller.startPresentation(engagement, hasBlePermissions = false)

        // Simulate verifier establishing ECDH session and building SessionEstablishment
        val readerKey = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val verifierCopy = WalletOwnedMdocEngagement.start()
        // Build a valid SessionEstablishment targeting `engagement`:
        // Derive matching SKReader using a separate test helper via engagement's own public key
        val requestPlaintext = CborEncoding.map(CborEncoding.text("version") to CborEncoding.text("1.0"))
        val secret = javax.crypto.KeyAgreement.getInstance("ECDH").run {
            init(readerKey.private)
            doPhase(engagement.walletSessionPublicKey, true)
            generateSecret()
        }
        val readerCose = CborEncoding.map(
            CborEncoding.integer(1L) to CborEncoding.integer(2L),
            CborEncoding.integer(-1L) to CborEncoding.integer(1L),
            CborEncoding.integer(-2L) to CborEncoding.bytes(fixedCoord((readerKey.public as java.security.interfaces.ECPublicKey).w.affineX)),
            CborEncoding.integer(-3L) to CborEncoding.bytes(fixedCoord((readerKey.public as java.security.interfaces.ECPublicKey).w.affineY)),
        )
        val transcript = CborEncoding.array(
            byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(engagement.encodedDeviceEngagement),
            byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(readerCose),
            CborEncoding.nullValue(),
        )
        val salt = java.security.MessageDigest.getInstance("SHA-256")
            .digest(byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(transcript))
        val prk = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(salt, "HmacSHA256"))
            doFinal(secret)
        }
        val skReader = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(prk, "HmacSHA256"))
            doFinal("SKReader\u0001".toByteArray(Charsets.US_ASCII))
        }
        val nonce = ByteBuffer.allocate(12).putInt(0).putInt(0).putInt(1).array()
        val encryptedReq = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").run {
            init(javax.crypto.Cipher.ENCRYPT_MODE, SecretKeySpec(skReader, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce))
            doFinal(requestPlaintext)
        }
        val sessionEstablishment = WalletOwnedMdocEngagement.encodeSessionEstablishment(readerKey.public, encryptedReq)

        var receivedRequest: ByteArray? = null
        val responseSessionData = controller.handleIncomingSessionEstablishment(sessionEstablishment) { req ->
            receivedRequest = req.copyOf()
            CborEncoding.map(CborEncoding.text("status") to CborEncoding.integer(0L))
        }
        assertArrayEquals(requestPlaintext, receivedRequest)
        assertTrue(responseSessionData.isNotEmpty())
        assertNotNull(verifierCopy.eDeviceKeyBytes)
        controller.stopAll()
    }

    @Test
    fun incomingBleSessionEstablishmentRequiresExplicitConsentAndDenyLeavesPidPoolUntouched() {
        val pool = PidBatchPool(lowWaterMark = 1)
        pool.addBatch(
            listOf(
                SingleUsePidInstance("pid-consent-1", "alias-consent-1", 1, "cred-1".toByteArray()),
                SingleUsePidInstance("pid-consent-2", "alias-consent-2", 2, "cred-2".toByteArray()),
            ),
        )

        fun buildSessionEstablishmentFor(engagement: WalletOwnedMdocEngagement): ByteArray {
            val readerKey = KeyPairGenerator.getInstance("EC").run {
                initialize(ECGenParameterSpec("secp256r1"))
                generateKeyPair()
            }
            val itemsRequest = CborEncoding.map(
                CborEncoding.text("docType") to CborEncoding.text("eu.europa.ec.av.1"),
                CborEncoding.text("nameSpaces") to CborEncoding.map(
                    CborEncoding.text("eu.europa.ec.av.1") to CborEncoding.map(
                        CborEncoding.text("age_over_18") to byteArrayOf(0xF4.toByte()),
                    ),
                ),
            )
            val deviceRequest = CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("docRequests") to CborEncoding.array(
                    CborEncoding.map(
                        CborEncoding.text("itemsRequest") to (byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(itemsRequest)),
                    ),
                ),
            )
            val secret = javax.crypto.KeyAgreement.getInstance("ECDH").run {
                init(readerKey.private)
                doPhase(engagement.walletSessionPublicKey, true)
                generateSecret()
            }
            val readerCose = CborEncoding.map(
                CborEncoding.integer(1L) to CborEncoding.integer(2L),
                CborEncoding.integer(-1L) to CborEncoding.integer(1L),
                CborEncoding.integer(-2L) to CborEncoding.bytes(fixedCoord((readerKey.public as java.security.interfaces.ECPublicKey).w.affineX)),
                CborEncoding.integer(-3L) to CborEncoding.bytes(fixedCoord((readerKey.public as java.security.interfaces.ECPublicKey).w.affineY)),
            )
            val transcript = CborEncoding.array(
                byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(engagement.encodedDeviceEngagement),
                byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(readerCose),
                CborEncoding.nullValue(),
            )
            val salt = java.security.MessageDigest.getInstance("SHA-256")
                .digest(byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(transcript))
            val prk = Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(salt, "HmacSHA256"))
                doFinal(secret)
            }
            val skReader = Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(prk, "HmacSHA256"))
                doFinal("SKReader\u0001".toByteArray(Charsets.US_ASCII))
            }
            val nonce = ByteBuffer.allocate(12).putInt(0).putInt(0).putInt(1).array()
            val encrypted = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").run {
                init(javax.crypto.Cipher.ENCRYPT_MODE, SecretKeySpec(skReader, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce))
                doFinal(deviceRequest)
            }
            return WalletOwnedMdocEngagement.encodeSessionEstablishment(readerKey.public, encrypted)
        }

        val controller = ProximityRadioController(Application())
        val transmitted = mutableListOf<ByteArray>()

        // 1. Incoming SessionEstablishment -> awaits consent; ZERO PIDs consumed, ZERO SessionData transmitted!
        val eng1 = WalletOwnedMdocEngagement.start()
        controller.startPresentation(eng1, hasBlePermissions = false)
        val parsed = controller.receiveIncomingSessionEstablishment(
            sessionEstablishmentCbor = buildSessionEstablishmentFor(eng1),
            sendOverTransport = { transmitted += it.copyOf(); true },
        )
        assertEquals("eu.europa.ec.av.1", parsed.docType)
        assertEquals(listOf("age_over_18"), parsed.allElementIdentifiers)
        assertFalse(parsed.readerAuthVerified)
        assertTrue(controller.hasPendingConsentRequest)
        assertEquals("PID pool must NOT be consumed before user Allow", 2, pool.remainingCount)
        assertTrue("SessionData must NOT be transmitted before user Allow", transmitted.isEmpty())

        // 2. Explicit Deny -> sends termination status, clears pending request, leaves PID pool UNTOUCHED!
        assertTrue(controller.denyPendingPresentation())
        assertFalse(controller.hasPendingConsentRequest)
        assertEquals("Deny must leave PID pool untouched", 2, pool.remainingCount)
        assertEquals(1, transmitted.size)
        transmitted.clear()

        // 3. Explicit Allow -> consumes exactly 1 PID inside scoped block and transmits encrypted SessionData!
        val eng2 = WalletOwnedMdocEngagement.start()
        controller.startPresentation(eng2, hasBlePermissions = false)
        controller.receiveIncomingSessionEstablishment(
            sessionEstablishmentCbor = buildSessionEstablishmentFor(eng2),
            sendOverTransport = { transmitted += it.copyOf(); true },
        )
        assertEquals(2, pool.remainingCount)
        assertTrue(transmitted.isEmpty())
        val approved = controller.approvePendingPresentation { _, req ->
            pool.withNextForPresentation { pid ->
                CborEncoding.map(
                    CborEncoding.text("version") to CborEncoding.text("1.0"),
                    CborEncoding.text("docType") to CborEncoding.text(req.docType),
                    CborEncoding.text("status") to CborEncoding.integer(0L),
                    CborEncoding.text("pid") to CborEncoding.bytes(pid.encodedCredential),
                )
            }
        }
        assertTrue(approved)
        assertEquals(1, pool.remainingCount)
        assertEquals(1, transmitted.size)
        assertTrue(eng2.isConsumed)
        controller.stopAll()
    }

    @Test
    fun blePeripheralRejectsUnstartedDeviceHijackAndZeroizesDispatchedChunks() {
        val transport = Iso18013BlePeripheralTransport(
            context = Application(),
            serviceUuid = UUID.randomUUID(),
            identValue = ByteArray(16) { it.toByte() },
            listener = object : Iso18013BlePeripheralTransport.Listener {
                override fun onSessionStarted(device: BluetoothDevice) {}
                override fun onMessageReceived(device: BluetoothDevice, payload: ByteArray) {}
                override fun onSessionEnded(device: BluetoothDevice?) {}
                override fun onTransportError(error: Throwable) {}
            },
        )

        // Connected device negotiating MTU does NOT become activeDevice and CANNOT write CLIENT2SERVER
        transport.handleMtuChangeAddress("AA:AA:AA:AA:AA:01", 185)
        assertNull(transport.activeDeviceAddressForTest())
        assertFalse(transport.isActiveDeviceAddress("AA:AA:AA:AA:AA:01"))
        assertNull(
            transport.acceptClient2ServerWriteForTest(
                "AA:AA:AA:AA:AA:01",
                byteArrayOf(Iso18013BleFramer.CHUNK_LAST, 0x01, 0x02),
            ),
        )

        // Legitimate reader negotiates MTU=250 and writes STATE_START -> binds activeDevice and loads its MTU
        transport.handleMtuChangeAddress("BB:BB:BB:BB:BB:02", 250)
        assertTrue(transport.handleStateStart("BB:BB:BB:BB:BB:02"))
        assertEquals("BB:BB:BB:BB:BB:02", transport.activeDeviceAddressForTest())
        assertEquals(250, transport.negotiatedMtuForTest())

        // Attacker device cannot hijack activeDevice with STATE_START or write CLIENT2SERVER
        assertFalse(transport.handleStateStart("AA:AA:AA:AA:AA:01"))
        assertNull(
            transport.acceptClient2ServerWriteForTest(
                "AA:AA:AA:AA:AA:01",
                byteArrayOf(Iso18013BleFramer.CHUNK_LAST, 0x09, 0x08),
            ),
        )
        assertArrayEquals(
            byteArrayOf(0x42, 0x43),
            transport.acceptClient2ServerWriteForTest(
                "BB:BB:BB:BB:BB:02",
                byteArrayOf(Iso18013BleFramer.CHUNK_LAST, 0x42, 0x43),
            ),
        )

        // Dispatched chunk arrays are zeroized immediately after sendChunk returns
        val liveChunkRefs = mutableListOf<ByteArray>()
        assertTrue(transport.enqueueAndPace("BB:BB:BB:BB:BB:02", ByteArray(50) { 0x5A }, mtu = 23) { chunk ->
            liveChunkRefs += chunk
            assertTrue(chunk.any { it != 0.toByte() })
            true
        })
        assertTrue("Head chunk must be zeroized after sendChunk returns", liveChunkRefs.first().all { it == 0.toByte() })

        // Disconnect clears active session cleanly
        assertTrue(transport.handleDisconnectAddress("BB:BB:BB:BB:BB:02"))
        assertNull(transport.activeDeviceAddressForTest())
    }

    @Test
    fun nfcHandoverReadFlagDoesNotFlipOnCcOrNlenReadOnlyOnFullNdefPayload() {
        val serviceUuid = UUID.fromString("45EFEF74-2B2C-4837-A9A3-B0E1D05A6917")
        val engagementCbor = ByteArray(48) { (it + 1).toByte() }
        val ndefMessage = Iso18013NfcHandoverService.setActiveHandover(serviceUuid, engagementCbor)
        try {
            val selectAid = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, 0x07) + Iso18013NdefApduProcessor.NDEF_APP_AID
            assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, Iso18013NfcHandoverService.processApduLocked(selectAid))

            // SELECT E103 (CC) + READ BINARY CC -> MUST NOT mark handover read!
            val selectCc = byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x0C, 0x02, 0xE1.toByte(), 0x03)
            assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, Iso18013NfcHandoverService.processApduLocked(selectCc))
            Iso18013NfcHandoverService.processApduLocked(byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, 0x0F))
            assertNull("Reading E103 CC must NOT mark NFC handover read", Iso18013NfcHandoverService.activeHandoverSelectIfRead())

            // SELECT E104 (NDEF) + READ BINARY only NLEN (2 bytes) -> MUST NOT mark handover read!
            val selectNdef = byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x0C, 0x02, 0xE1.toByte(), 0x04)
            assertArrayEquals(Iso18013NdefApduProcessor.SW_OK, Iso18013NfcHandoverService.processApduLocked(selectNdef))
            Iso18013NfcHandoverService.processApduLocked(byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, 0x02))
            assertNull("Reading only 2-byte NLEN must NOT mark NFC handover read", Iso18013NfcHandoverService.activeHandoverSelectIfRead())

            // Partial NDEF payload read -> still NOT fully read
            Iso18013NfcHandoverService.processApduLocked(byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x02, 0x10))
            assertNull("Partial NDEF read must NOT mark NFC handover read", Iso18013NfcHandoverService.activeHandoverSelectIfRead())

            // Complete NDEF payload read through end -> NOW marks handover read!
            val remaining = ndefMessage.size - 0x10
            Iso18013NfcHandoverService.processApduLocked(
                byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x12, remaining.toByte()),
            )
            assertArrayEquals(ndefMessage, Iso18013NfcHandoverService.activeHandoverSelectIfRead())
        } finally {
            Iso18013NfcHandoverService.clearActiveHandover()
        }
    }

    @Test
    fun pidBatchPoolRollsBackOnPersistFailureAndWalletSessionFailsClosedOnCorruptVault() {
        val failingStore = object : PidBatchPoolStore {
            override fun load(): PidBatchPoolSnapshot? = null
            override fun save(snapshot: PidBatchPoolSnapshot) {
                throw java.io.IOException("Simulated disk write failure")
            }
        }
        val pool = PidBatchPool(lowWaterMark = 1, store = failingStore)
        val item = SingleUsePidInstance("pid-fail-1", "alias-fail-1", 1, "secret".toByteArray())
        assertThrows(java.io.IOException::class.java) {
            pool.addBatch(listOf(item))
        }
        assertEquals("Failed persist must leave in-memory pool untouched", 0, pool.remainingCount)

        // Existing vault file on disk that fails to open MUST fail closed (not silently drop to store = null)
        val tempRoot = java.nio.file.Files.createTempDirectory("bgow-pid-vault-test").toFile()
        try {
            val vaultDir = java.io.File(tempRoot, "pid-batch-pool").apply { mkdirs() }
            java.io.File(vaultDir, "vault-v1").writeBytes(byteArrayOf(1, 2, 3, 4))
            assertThrows(IllegalStateException::class.java) {
                openPidBatchPool(
                    application = Application(),
                    noBackupDir = tempRoot,
                    openStore = { throw java.security.GeneralSecurityException("Keystore decryption failure") },
                )
            }
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun pureKotlinQrDecoderBlockDataCountsMatchIso18004Table9AcrossAll48Entries() {
        val totalCodewords = intArrayOf(26, 44, 70, 100, 134, 172, 196, 242, 292, 346, 404, 466)
        val ecPerBlock = arrayOf(
            intArrayOf(10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22), // M
            intArrayOf(7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24),  // L
            intArrayOf(17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28), // H
            intArrayOf(13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26), // Q
        )
        assertEquals(4, PureKotlinQrDecoder.BLOCK_DATA_COUNTS.size)
        for (ecBits in 0 until 4) {
            assertEquals(12, PureKotlinQrDecoder.BLOCK_DATA_COUNTS[ecBits].size)
            for (version in 1..12) {
                val blocks = PureKotlinQrDecoder.BLOCK_DATA_COUNTS[ecBits][version - 1]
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
    fun walletCameraQrScannerIgnoresNonEngagementFramesWithoutDispatchingError() {
        val engagement = WalletOwnedMdocEngagement.start()
        var frameIdx = 0
        val errors = mutableListOf<Throwable>()
        val parsed = mutableListOf<ParsedEngagementUri>()
        val scanner = CameraQrEngagementScanner(
            context = Application(),
            frameDecoder = { _, _, _ ->
                when (frameIdx++) {
                    0 -> "https://example.org/ordinary-qr"
                    1 -> "mdoc:!!!invalid!!!"
                    else -> engagement.qrUri
                }
            },
            onEngagement = { parsed += it },
            onError = { errors += it },
            callbackDispatcher = { it.run() },
        )

        val dummyLuma = ByteArray(25 * 25)
        assertFalse(scanner.processLumaFrame(dummyLuma, 25, 25))
        assertFalse(scanner.processLumaFrame(dummyLuma, 25, 25))
        assertTrue("Noisy/non-engagement QR frames must not fail scanner", errors.isEmpty())

        assertTrue(scanner.processLumaFrame(dummyLuma, 25, 25))
        assertEquals(1, parsed.size)
        assertEquals(engagement.qrUri, parsed.single().rawUri)
        assertTrue(errors.isEmpty())
    }

    private fun fixedCoord(value: java.math.BigInteger): ByteArray {
        val raw = value.toByteArray()
        val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, 33) else raw
        return ByteArray(32 - unsigned.size) + unsigned
    }

    @Test
    fun deviceAuthenticationSigningFailureTransmitsTerminationAndNeverEmitsEmptyDeviceAuth() {
        val pool = PidBatchPool(lowWaterMark = 1)
        val fakeIssuerSigned = CborEncoding.map(
            CborEncoding.text("issuerAuth") to CborEncoding.bytes("secret-issuer-signed-marker".toByteArray()),
        )
        pool.addBatch(
            listOf(
                SingleUsePidInstance("pid-fail-sign", "alias-fail-sign", 1, fakeIssuerSigned),
                SingleUsePidInstance("pid-ok-sign", "alias-ok-sign", 2, fakeIssuerSigned),
            ),
        )

        fun makeEstablishment(engagement: WalletOwnedMdocEngagement): Pair<ByteArray, ByteArray> {
            val readerKey = KeyPairGenerator.getInstance("EC").run {
                initialize(ECGenParameterSpec("secp256r1"))
                generateKeyPair()
            }
            val itemsRequest = CborEncoding.map(
                CborEncoding.text("docType") to CborEncoding.text("eu.europa.ec.av.1"),
                CborEncoding.text("nameSpaces") to CborEncoding.map(
                    CborEncoding.text("eu.europa.ec.av.1") to CborEncoding.map(
                        CborEncoding.text("age_over_18") to byteArrayOf(0xF4.toByte()),
                    ),
                ),
            )
            val deviceRequest = CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("docRequests") to CborEncoding.array(
                    CborEncoding.map(
                        CborEncoding.text("itemsRequest") to (byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(itemsRequest)),
                    ),
                ),
            )
            val secret = javax.crypto.KeyAgreement.getInstance("ECDH").run {
                init(readerKey.private)
                doPhase(engagement.walletSessionPublicKey, true)
                generateSecret()
            }
            val readerCose = CborEncoding.map(
                CborEncoding.integer(1L) to CborEncoding.integer(2L),
                CborEncoding.integer(-1L) to CborEncoding.integer(1L),
                CborEncoding.integer(-2L) to CborEncoding.bytes(fixedCoord((readerKey.public as java.security.interfaces.ECPublicKey).w.affineX)),
                CborEncoding.integer(-3L) to CborEncoding.bytes(fixedCoord((readerKey.public as java.security.interfaces.ECPublicKey).w.affineY)),
            )
            val transcript = CborEncoding.array(
                byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(engagement.encodedDeviceEngagement),
                byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(readerCose),
                CborEncoding.nullValue(),
            )
            val salt = java.security.MessageDigest.getInstance("SHA-256")
                .digest(byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(transcript))
            val prk = Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(salt, "HmacSHA256"))
                doFinal(secret)
            }
            val skReader = Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(prk, "HmacSHA256"))
                doFinal("SKReader\u0001".toByteArray(Charsets.US_ASCII))
            }
            val skDevice = Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(prk, "HmacSHA256"))
                doFinal("SKDevice\u0001".toByteArray(Charsets.US_ASCII))
            }
            val nonce = ByteBuffer.allocate(12).putInt(0).putInt(0).putInt(1).array()
            val encrypted = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").run {
                init(javax.crypto.Cipher.ENCRYPT_MODE, SecretKeySpec(skReader, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce))
                doFinal(deviceRequest)
            }
            return WalletOwnedMdocEngagement.encodeSessionEstablishment(readerKey.public, encrypted) to skDevice
        }

        val controller = ProximityRadioController(Application())

        // 1. Signing returns null -> MUST fail closed: transmit ONLY ISO 18013-5 termination (status=20),
        // NEVER transmit issuerSigned or empty deviceAuth: {}!
        val engFail = WalletOwnedMdocEngagement.start()
        val (estFail, _) = makeEstablishment(engFail)
        val sentFail = mutableListOf<ByteArray>()
        controller.startPresentation(engFail, hasBlePermissions = false)
        controller.receiveIncomingSessionEstablishment(
            sessionEstablishmentCbor = estFail,
            sendOverTransport = { sentFail += it.copyOf(); true },
        )
        val failOutcome = controller.approvePendingPresentation { transcript, req ->
            pool.withNextForPresentation { pid ->
                buildSignedPidDeviceResponse(
                    sessionTranscript = transcript,
                    docType = req.docType,
                    singleUsePid = pid,
                    signDeviceAuthentication = { _, _ -> null },
                )
            }
        }
        assertFalse("Signing failure must abort presentation", failOutcome)
        assertEquals(1, sentFail.size)
        assertArrayEquals(
            "Signing failure must transmit ISO 18013-5 termination (status = 20)",
            EstablishedMdocSession.encodeSessionTermination(),
            sentFail.single(),
        )
        assertFalse(
            "Termination payload must never leak issuerSigned bytes",
            String(sentFail.single(), Charsets.ISO_8859_1).contains("secret-issuer-signed-marker"),
        )

        // 2. Signing succeeds -> emits real detached ES256 deviceSignature inside deviceAuth (never empty map).
        val holderKey = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val engOk = WalletOwnedMdocEngagement.start()
        val (estOk, skDeviceOk) = makeEstablishment(engOk)
        val sentOk = mutableListOf<ByteArray>()
        controller.startPresentation(engOk, hasBlePermissions = false)
        controller.receiveIncomingSessionEstablishment(
            sessionEstablishmentCbor = estOk,
            sendOverTransport = { sentOk += it.copyOf(); true },
        )
        val okOutcome = controller.approvePendingPresentation { transcript, req ->
            pool.withNextForPresentation { pid ->
                buildSignedPidDeviceResponse(
                    sessionTranscript = transcript,
                    docType = req.docType,
                    singleUsePid = pid,
                    signDeviceAuthentication = { _, sigStructure ->
                        java.security.Signature.getInstance("SHA256withECDSA").run {
                            initSign(holderKey.private)
                            update(sigStructure)
                            sign()
                        }
                    },
                )
            }
        }
        assertTrue(okOutcome)
        assertEquals(1, sentOk.size)
        // Extract encrypted data field from SessionData and decrypt with skDeviceOk
        val rawSessionData = sentOk.single()
        assertFalse(rawSessionData.contentEquals(EstablishedMdocSession.encodeSessionTermination()))
        // Confirm decrypted response contains "deviceSignature" and NOT empty deviceAuth {}
        val dataKeyIdx = String(rawSessionData, Charsets.ISO_8859_1).indexOf("data")
        assertTrue(dataKeyIdx >= 0)
        // SessionData is {"data": bstr, "status": 20}; extract ciphertext bstr via simple CBOR length decode
        var p = dataKeyIdx + 4
        val ai = rawSessionData[p++].toInt() and 0x1F
        val cipherLen = when (ai) {
            in 0..23 -> ai
            24 -> rawSessionData[p++].toInt() and 0xFF
            25 -> ((rawSessionData[p++].toInt() and 0xFF) shl 8) or (rawSessionData[p++].toInt() and 0xFF)
            else -> error("Unexpected CBOR length")
        }
        val ciphertext = rawSessionData.copyOfRange(p, p + cipherLen)
        val deviceNonce = ByteBuffer.allocate(12).putInt(0).putInt(1).putInt(1).array()
        val decrypted = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").run {
            init(javax.crypto.Cipher.DECRYPT_MODE, SecretKeySpec(skDeviceOk, "AES"), javax.crypto.spec.GCMParameterSpec(128, deviceNonce))
            doFinal(ciphertext)
        }
        assertTrue(String(decrypted, Charsets.ISO_8859_1).contains("deviceSignature"))
        controller.stopAll()
    }

    @Test
    fun blePeripheralRejectsInvalidStateWriteFromNonActiveDeviceWithoutDisruptingActiveSession() {
        val errors = mutableListOf<Throwable>()
        val transport = Iso18013BlePeripheralTransport(
            context = Application(),
            serviceUuid = UUID.randomUUID(),
            identValue = ByteArray(16) { it.toByte() },
            listener = object : Iso18013BlePeripheralTransport.Listener {
                override fun onSessionStarted(device: BluetoothDevice) {}
                override fun onMessageReceived(device: BluetoothDevice, payload: ByteArray) {}
                override fun onSessionEnded(device: BluetoothDevice?) {}
                override fun onTransportError(error: Throwable) { errors += error }
            },
        )

        // Start active session for legitimate reader
        assertTrue(transport.handleStateStart("BB:BB:BB:BB:BB:02"))
        // Legitimate reader sends first chunk of multi-chunk payload
        assertNull(
            transport.acceptClient2ServerWriteForTest(
                "BB:BB:BB:BB:BB:02",
                byteArrayOf(Iso18013BleFramer.CHUNK_MORE, 0x11, 0x22),
            ),
        )

        // Non-active device writes invalid byte (0xFF) to STATE_UUID -> GATT_WRITE_NOT_PERMITTED, NO onTransportError!
        var nonActiveStatus = -1
        val returnedNonActive = transport.handleInvalidStateWrite("AA:AA:AA:AA:AA:01") { status ->
            nonActiveStatus = status
        }
        assertEquals(BluetoothGatt.GATT_WRITE_NOT_PERMITTED, returnedNonActive)
        assertEquals(BluetoothGatt.GATT_WRITE_NOT_PERMITTED, nonActiveStatus)
        assertTrue("Non-active invalid STATE write must NOT fire onTransportError", errors.isEmpty())
        assertEquals("BB:BB:BB:BB:BB:02", transport.activeDeviceAddressForTest())

        // Active session remains completely intact and completes reassembly
        assertArrayEquals(
            byteArrayOf(0x11, 0x22, 0x33, 0x44),
            transport.acceptClient2ServerWriteForTest(
                "BB:BB:BB:BB:BB:02",
                byteArrayOf(Iso18013BleFramer.CHUNK_LAST, 0x33, 0x44),
            ),
        )

        // Active device writing invalid byte (0xFF) to STATE_UUID -> GATT_INVALID_ATTRIBUTE_LENGTH + onTransportError
        var activeStatus = -1
        val returnedActive = transport.handleInvalidStateWrite("BB:BB:BB:BB:BB:02") { status ->
            activeStatus = status
        }
        assertEquals(BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH, returnedActive)
        assertEquals(BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH, activeStatus)
        assertEquals(1, errors.size)
    }

    @Test
    fun readerAuthParserEnforcesPathLenConstraintIntermediateCriticalExtsLeafKeyUsageAndP256Curve() {
        val now = Instant.parse("2026-12-01T12:00:00Z")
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
        fun derUtc(instant: Instant): ByteArray {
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
            keyUsageBits: Byte? = if (isCa) 0x04 else 0x80.toByte(),
            keyUsageUnused: Int = if (isCa) 2 else 7,
            extraExtensions: List<ByteArray> = emptyList(),
        ): java.security.cert.X509Certificate {
            val algId = derSeq(derOid("1.2.840.10045.4.3.2"))
            val bcInner = when {
                !isCa -> derSeq()
                pathLen != null -> derSeq(derBool(true), derInt(java.math.BigInteger.valueOf(pathLen.toLong())))
                else -> derSeq(derBool(true))
            }
            val exts = mutableListOf(derExt("2.5.29.19", true, bcInner))
            if (keyUsageBits != null) {
                exts += derExt("2.5.29.15", true, derBitString(byteArrayOf(keyUsageBits), keyUsageUnused))
            }
            exts += extraExtensions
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
            val sig = java.security.Signature.getInstance("SHA256withECDSA").run {
                initSign(issuerPrivate)
                update(tbs)
                sign()
            }
            val der = derSeq(tbs, algId, derBitString(sig))
            return java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(java.io.ByteArrayInputStream(der)) as java.security.cert.X509Certificate
        }

        fun genEc(curve: String = "secp256r1") = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec(curve))
            generateKeyPair()
        }

        val transcript = CborEncoding.array(CborEncoding.nullValue(), CborEncoding.nullValue(), CborEncoding.nullValue())
        val itemsRequest = CborEncoding.map(
            CborEncoding.text("docType") to CborEncoding.text("eu.europa.ec.av.1"),
            CborEncoding.text("nameSpaces") to CborEncoding.map(
                CborEncoding.text("eu.europa.ec.av.1") to CborEncoding.map(
                    CborEncoding.text("age_over_18") to byteArrayOf(0xF4.toByte()),
                ),
            ),
        )
        val itemsRequestTag24 = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(itemsRequest)

        fun buildRequestWithReaderAuth(
            signerPrivate: java.security.PrivateKey,
            x5chain: List<java.security.cert.X509Certificate>,
            rawSigOverride: ByteArray? = null,
        ): ByteArray {
            val readerAuthStruct = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(
                CborEncoding.array(
                    CborEncoding.text("ReaderAuthentication"),
                    transcript,
                    itemsRequestTag24,
                ),
            )
            val protectedHeader = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))
            val sigStructure = CborEncoding.array(
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(protectedHeader),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(readerAuthStruct),
            )
            val sigP1363 = rawSigOverride ?: run {
                val der = java.security.Signature.getInstance("SHA256withECDSA").run {
                    initSign(signerPrivate)
                    update(sigStructure)
                    sign()
                }
                MdocDeviceRequestParser.derToP1363(der)
            }
            val x5chainCbor = if (x5chain.size == 1) {
                CborEncoding.bytes(x5chain.single().encoded)
            } else {
                CborEncoding.array(*x5chain.map { CborEncoding.bytes(it.encoded) }.toTypedArray())
            }
            val readerAuthCose = CborEncoding.array(
                CborEncoding.bytes(protectedHeader),
                CborEncoding.map(CborEncoding.integer(33L) to x5chainCbor),
                CborEncoding.nullValue(),
                CborEncoding.bytes(sigP1363),
            )
            return CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("docRequests") to CborEncoding.array(
                    CborEncoding.map(
                        CborEncoding.text("itemsRequest") to itemsRequestTag24,
                        CborEncoding.text("readerAuth") to readerAuthCose,
                    ),
                ),
            )
        }

        val rootKey = genEc()
        val intKey = genEc()
        val leafKey = genEc()

        // 1. Root with pathLenConstraint = 0 MUST reject [leaf, intermediate, root] and [leaf, intermediate]
        val rootPathLen0 = issueCert("Reader Root", "Reader Root", rootKey.public, rootKey.private, 1, isCa = true, pathLen = 0)
        val intermediate = issueCert("Reader Intermediate", "Reader Root", intKey.public, rootKey.private, 2, isCa = true, pathLen = 0)
        val leaf = issueCert("Verified Reader", "Reader Intermediate", leafKey.public, intKey.private, 3, isCa = false)

        val parsedIncluded = MdocDeviceRequestParser.parse(
            deviceRequestCbor = buildRequestWithReaderAuth(leafKey.private, listOf(leaf, intermediate, rootPathLen0)),
            sessionTranscript = transcript,
            trustedReaderRoots = listOf(rootPathLen0),
            now = now,
        )
        assertFalse("[leaf, intermediate, root(pathLen=0)] must be rejected", parsedIncluded.readerAuthVerified)

        val parsedOmitted = MdocDeviceRequestParser.parse(
            deviceRequestCbor = buildRequestWithReaderAuth(leafKey.private, listOf(leaf, intermediate)),
            sessionTranscript = transcript,
            trustedReaderRoots = listOf(rootPathLen0),
            now = now,
        )
        assertFalse("[leaf, intermediate] under root(pathLen=0) must be rejected", parsedOmitted.readerAuthVerified)

        // 2. Control: Root with pathLenConstraint = 1 ACCEPTS the exact same [leaf, intermediate] chain!
        val rootPathLen1 = issueCert("Reader Root", "Reader Root", rootKey.public, rootKey.private, 10, isCa = true, pathLen = 1)
        val parsedValid = MdocDeviceRequestParser.parse(
            deviceRequestCbor = buildRequestWithReaderAuth(leafKey.private, listOf(leaf, intermediate)),
            sessionTranscript = transcript,
            trustedReaderRoots = listOf(rootPathLen1),
            now = now,
        )
        assertTrue("[leaf, intermediate] under root(pathLen=1) must verify", parsedValid.readerAuthVerified)
        assertEquals("Verified Reader", parsedValid.readerIdentity)

        // 3. Intermediate with unsupported critical extension MUST be rejected
        val badIntermediate = issueCert(
            "Reader Intermediate", "Reader Root", intKey.public, rootKey.private, 11, isCa = true, pathLen = 0,
            extraExtensions = listOf(derExt("1.2.3.4.5.6.7.8.9", true, derOctet(byteArrayOf(0x01)))),
        )
        val parsedBadInt = MdocDeviceRequestParser.parse(
            deviceRequestCbor = buildRequestWithReaderAuth(leafKey.private, listOf(leaf, badIntermediate)),
            sessionTranscript = transcript,
            trustedReaderRoots = listOf(rootPathLen1),
            now = now,
        )
        assertFalse("Intermediate with unsupported critical extension must be rejected", parsedBadInt.readerAuthVerified)

        // 4. Leaf missing digitalSignature key usage MUST be rejected
        val leafNoDigitalSig = issueCert(
            "Verified Reader", "Reader Intermediate", leafKey.public, intKey.private, 12,
            isCa = false, keyUsageBits = 0x20, keyUsageUnused = 5, // keyEncipherment only
        )
        val parsedNoDigitalSig = MdocDeviceRequestParser.parse(
            deviceRequestCbor = buildRequestWithReaderAuth(leafKey.private, listOf(leafNoDigitalSig, intermediate)),
            sessionTranscript = transcript,
            trustedReaderRoots = listOf(rootPathLen1),
            now = now,
        )
        assertFalse("Leaf without digitalSignature keyUsage must be rejected", parsedNoDigitalSig.readerAuthVerified)

        // 5. Leaf using non-P-256 curve (P-384) MUST be rejected
        val p384Key = genEc("secp384r1")
        val p384Leaf = issueCert("P384 Reader", "Reader Intermediate", p384Key.public, intKey.private, 13, isCa = false)
        val parsedP384 = MdocDeviceRequestParser.parse(
            deviceRequestCbor = buildRequestWithReaderAuth(p384Key.private, listOf(p384Leaf, intermediate), rawSigOverride = ByteArray(64) { 1 }),
            sessionTranscript = transcript,
            trustedReaderRoots = listOf(rootPathLen1),
            now = now,
        )
        assertFalse("Non-P-256 leaf key must be rejected", parsedP384.readerAuthVerified)
    }
}
