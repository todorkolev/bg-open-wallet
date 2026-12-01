package bg.openwallet.wallet

import android.app.Application
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.wallet.proximity.EngagementUriParser
import bg.openwallet.wallet.proximity.Iso18013BleFramer
import bg.openwallet.wallet.proximity.Iso18013NdefApduProcessor
import bg.openwallet.wallet.proximity.Iso18013NdefHandoverBuilder
import bg.openwallet.wallet.proximity.Iso18013NfcHandoverService
import bg.openwallet.wallet.proximity.ParsedEngagementUri
import bg.openwallet.wallet.proximity.ProximityRadioController
import bg.openwallet.wallet.proximity.RadioChannelStatus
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
            pool.addBatch(listOf(first))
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

        // Consume remaining 3 instances and verify exhaustion
        val consumedIds = mutableSetOf(first.instanceId, second.instanceId)
        repeat(3) {
            val next = pool.consumeNextForPresentation()
            assertNotNull(next)
            assertTrue("Duplicate instance returned: ${next.instanceId}", consumedIds.add(next.instanceId))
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
}
