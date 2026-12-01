package bg.openwallet.verifier

import android.app.Application
import bg.openwallet.verifier.proximity.Iso18013BleCentralFramer
import bg.openwallet.verifier.proximity.Iso18013HandoverSelect
import bg.openwallet.verifier.proximity.Iso18013NfcApduExchange
import bg.openwallet.verifier.proximity.VerifierProximityController
import bg.openwallet.verifier.proximity.VerifierRadioStatus
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ProximityTransportTest {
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
    fun verifierProximityControllerHandlesMissingRadiosAndZeroizesHandover() {
        val controller = VerifierProximityController(Application())
        val serviceUuid = UUID.fromString("45EFEF74-2B2C-4837-A9A3-B0E1D05A6917")
        val engagementCbor = byteArrayOf(0xA3.toByte(), 0x00, 0x63, 0x31, 0x2E, 0x30)
        val rawNdef = byteArrayOf(0xD1.toByte(), 0x02, 0x01, 0x48, 0x73, 0x15)
        val handover = Iso18013HandoverSelect(serviceUuid, engagementCbor, rawNdef)

        // Without BLE permissions, handover is detected, BLE reports permission required, and handover bytes are zeroized.
        controller.handleHandoverSelect(handover)
        assertTrue(controller.state.value.handoverDetected)
        assertEquals(VerifierRadioStatus.PERMISSION_REQUIRED, controller.state.value.bleStatus)
        assertTrue(engagementCbor.all { it == 0.toByte() })
        assertTrue(rawNdef.all { it == 0.toByte() })

        // With BLE permissions granted on JVM/emulator without BLE hardware, falls back cleanly without crashing.
        controller.updateBlePermissions(true)
        val expectedIdent = Iso18013BleCentralFramer.deriveExpectedBleIdent(byteArrayOf(1, 2, 3, 4))
        assertFalse(controller.connectBleCentral(serviceUuid, expectedIdent))
        assertEquals(VerifierRadioStatus.UNAVAILABLE, controller.state.value.bleStatus)

        controller.stopScanning(null)
        assertFalse(controller.isScanningActive)
        assertEquals(VerifierRadioStatus.IDLE, controller.state.value.bleStatus)
        assertEquals(VerifierRadioStatus.IDLE, controller.state.value.nfcStatus)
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
