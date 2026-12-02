package bg.openwallet.verifier.proximity

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID

/** Parsed NFC Forum Type 4 Tag Capability Container parameters. */
data class NfcType4CapabilityContainer(
    val mappingVersion: Int,
    val maxReadLength: Int,
    val ndefFileId: ByteArray,
    val maxNdefFileSize: Int,
) {
    override fun equals(other: Any?): Boolean =
        other is NfcType4CapabilityContainer &&
            mappingVersion == other.mappingVersion &&
            maxReadLength == other.maxReadLength &&
            ndefFileId.contentEquals(other.ndefFileId) &&
            maxNdefFileSize == other.maxNdefFileSize

    override fun hashCode(): Int {
        var result = mappingVersion
        result = 31 * result + maxReadLength
        result = 31 * result + ndefFileId.contentHashCode()
        result = 31 * result + maxNdefFileSize
        return result
    }
}

/** Parsed ISO/IEC 18013-5 NFC Handover Select payload extracted from the wallet HCE service. */
data class Iso18013HandoverSelect(
    val bleServiceUuid: UUID,
    val deviceEngagementCbor: ByteArray,
    val rawNdefMessage: ByteArray,
) {
    override fun equals(other: Any?): Boolean =
        other is Iso18013HandoverSelect &&
            bleServiceUuid == other.bleServiceUuid &&
            deviceEngagementCbor.contentEquals(other.deviceEngagementCbor) &&
            rawNdefMessage.contentEquals(other.rawNdefMessage)

    override fun hashCode(): Int {
        var result = bleServiceUuid.hashCode()
        result = 31 * result + deviceEngagementCbor.contentHashCode()
        result = 31 * result + rawNdefMessage.contentHashCode()
        return result
    }
}

/**
 * Pure-Kotlin ISO/IEC 7816-4 Type 4 Tag APDU builder, reader sequence, and NDEF Handover Select parser.
 */
object Iso18013NfcApduExchange {
    val NDEF_APP_AID = byteArrayOf(0xD2.toByte(), 0x76, 0x00, 0x00, 0x85.toByte(), 0x01, 0x01)
    val CC_FILE_ID = byteArrayOf(0xE1.toByte(), 0x03)

    private const val MAX_NDEF_BYTES = 32765
    private const val TYPE_HANDOVER_SELECT = "Hs"
    private const val TYPE_BLE_OOB = "application/vnd.bluetooth.le.oob"
    private const val TYPE_DEVICE_ENGAGEMENT = "iso.org:18013:deviceengagement"

    fun selectNdefApplicationApdu(): ByteArray =
        byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, NDEF_APP_AID.size.toByte()) + NDEF_APP_AID + byteArrayOf(0x00)

    fun selectFileApdu(fileId: ByteArray): ByteArray {
        require(fileId.size == 2) { "ISO 7816-4 file ID must be 2 bytes" }
        return byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x0C, 0x02, fileId[0], fileId[1])
    }

    fun readBinaryApdu(offset: Int, length: Int): ByteArray {
        require(offset in 0..0x7FFF) { "READ BINARY offset out of range: $offset" }
        require(length in 1..255) { "READ BINARY short Le must be in 1..255: $length" }
        return byteArrayOf(
            0x00,
            0xB0.toByte(),
            ((offset ushr 8) and 0xFF).toByte(),
            (offset and 0xFF).toByte(),
            (length and 0xFF).toByte(),
        )
    }

    fun isSuccessResponse(response: ByteArray): Boolean =
        response.size >= 2 &&
            response[response.size - 2] == 0x90.toByte() &&
            response[response.size - 1] == 0x00.toByte()

    fun requireSuccessPayload(response: ByteArray, step: String): ByteArray {
        require(isSuccessResponse(response)) {
            val sw = if (response.size >= 2) {
                "%02X%02X".format(response[response.size - 2], response[response.size - 1])
            } else {
                "SHORT"
            }
            "NFC Type 4 Tag $step failed with SW=$sw"
        }
        return response.copyOf(response.size - 2)
    }

    fun parseCapabilityContainer(cc: ByteArray): NfcType4CapabilityContainer {
        require(cc.size >= 15) { "Capability Container must be at least 15 bytes" }
        val ccLen = ((cc[0].toInt() and 0xFF) shl 8) or (cc[1].toInt() and 0xFF)
        require(ccLen in 15..cc.size) { "Invalid Capability Container length: $ccLen" }
        val mappingVersion = cc[2].toInt() and 0xFF
        val mle = (((cc[3].toInt() and 0xFF) shl 8) or (cc[4].toInt() and 0xFF)).coerceIn(1, 255)
        require(cc[7] == 0x04.toByte() && (cc[8].toInt() and 0xFF) >= 6) {
            "Capability Container missing NDEF File Control TLV"
        }
        val fileId = byteArrayOf(cc[9], cc[10])
        val maxNdefSize = ((cc[11].toInt() and 0xFF) shl 8) or (cc[12].toInt() and 0xFF)
        require(maxNdefSize in 3..0xFFFF) { "Invalid NDEF max file size: $maxNdefSize" }
        return NfcType4CapabilityContainer(mappingVersion, mle, fileId, maxNdefSize)
    }

    /**
     * Executes the complete NFC Forum Type 4 Tag read sequence over [transceive] and parses the
     * ISO/IEC 18013-5 Handover Select NDEF message.
     */
    fun readHandoverSelect(transceive: (ByteArray) -> ByteArray): Iso18013HandoverSelect {
        requireSuccessPayload(transceive(selectNdefApplicationApdu()), "SELECT NDEF AID")
        requireSuccessPayload(transceive(selectFileApdu(CC_FILE_ID)), "SELECT CC")
        val ccBytes = requireSuccessPayload(transceive(readBinaryApdu(0, 15)), "READ CC")
        val cc = parseCapabilityContainer(ccBytes)

        requireSuccessPayload(transceive(selectFileApdu(cc.ndefFileId)), "SELECT NDEF")
        val nlenBytes = requireSuccessPayload(transceive(readBinaryApdu(0, 2)), "READ NLEN")
        require(nlenBytes.size == 2) { "NLEN read did not return 2 bytes" }
        val ndefLength = ((nlenBytes[0].toInt() and 0xFF) shl 8) or (nlenBytes[1].toInt() and 0xFF)
        require(ndefLength in 1..minOf(MAX_NDEF_BYTES, cc.maxNdefFileSize)) {
            "Invalid NDEF message length: $ndefLength"
        }

        val ndefOut = ByteArrayOutputStream(ndefLength)
        var offset = 2
        var remaining = ndefLength
        while (remaining > 0) {
            val chunkLen = minOf(remaining, cc.maxReadLength)
            val chunk = requireSuccessPayload(transceive(readBinaryApdu(offset, chunkLen)), "READ NDEF")
            require(chunk.size in 1..remaining) {
                "Invalid NDEF chunk size ${chunk.size} (remaining=$remaining) at offset $offset"
            }
            ndefOut.write(chunk)
            offset += chunk.size
            remaining -= chunk.size
        }

        val ndefMessage = ndefOut.toByteArray()
        require(ndefMessage.size == ndefLength) { "Incomplete NDEF read" }
        return parseHandoverSelectNdef(ndefMessage)
    }

    fun parseHandoverSelectNdef(ndefMessage: ByteArray): Iso18013HandoverSelect {
        val records = parseNdefRecords(ndefMessage)
        require(records.isNotEmpty()) { "Empty NDEF message" }

        val hsRecord = records.first()
        require(hsRecord.tnf == 0x01 && hsRecord.type.toString(Charsets.US_ASCII) == TYPE_HANDOVER_SELECT) {
            "First NDEF record must be Handover Select (Hs)"
        }
        require(hsRecord.payload.isNotEmpty()) { "Handover Select record payload is empty" }

        val bleRecord = records.firstOrNull {
            it.tnf == 0x02 && it.type.toString(Charsets.US_ASCII) == TYPE_BLE_OOB
        } ?: throw IllegalArgumentException("Handover Select missing BLE OOB carrier record")
        val serviceUuid = extractBleServiceUuid(bleRecord.payload)

        val engagementRecord = records.firstOrNull {
            it.tnf == 0x04 && it.type.toString(Charsets.US_ASCII) == TYPE_DEVICE_ENGAGEMENT
        } ?: throw IllegalArgumentException("Handover Select missing ISO 18013-5 DeviceEngagement record")
        require(engagementRecord.payload.isNotEmpty()) { "DeviceEngagement CBOR payload is empty" }

        return Iso18013HandoverSelect(
            bleServiceUuid = serviceUuid,
            deviceEngagementCbor = engagementRecord.payload,
            rawNdefMessage = ndefMessage.copyOf(),
        )
    }

    private data class NdefRecord(val tnf: Int, val type: ByteArray, val id: ByteArray, val payload: ByteArray)

    private fun parseNdefRecords(message: ByteArray): List<NdefRecord> {
        val records = mutableListOf<NdefRecord>()
        var offset = 0
        var sawEnd = false
        while (offset < message.size) {
            val header = message[offset++].toInt() and 0xFF
            val tnf = header and 0x07
            val shortRecord = (header and 0x10) != 0
            val hasId = (header and 0x08) != 0
            val messageEnd = (header and 0x40) != 0

            require(offset < message.size) { "Truncated NDEF type length" }
            val typeLength = message[offset++].toInt() and 0xFF

            val payloadLengthLong: Long = if (shortRecord) {
                require(offset < message.size) { "Truncated NDEF short payload length" }
                (message[offset++].toInt() and 0xFF).toLong()
            } else {
                require(offset + 4 <= message.size) { "Truncated NDEF payload length" }
                val len = ((message[offset].toLong() and 0xFFL) shl 24) or
                    ((message[offset + 1].toLong() and 0xFFL) shl 16) or
                    ((message[offset + 2].toLong() and 0xFFL) shl 8) or
                    (message[offset + 3].toLong() and 0xFFL)
                offset += 4
                len
            }
            require(payloadLengthLong in 0L..MAX_NDEF_BYTES.toLong()) {
                "NDEF payload length out of bounds: $payloadLengthLong"
            }
            val payloadLength = payloadLengthLong.toInt()

            val idLength = if (hasId) {
                require(offset < message.size) { "Truncated NDEF ID length" }
                message[offset++].toInt() and 0xFF
            } else {
                0
            }

            val totalNeedLong = typeLength.toLong() + idLength.toLong() + payloadLengthLong
            require(offset.toLong() + totalNeedLong <= message.size.toLong()) { "Truncated NDEF record body" }

            val type = message.copyOfRange(offset, offset + typeLength)
            offset += typeLength
            val id = message.copyOfRange(offset, offset + idLength)
            offset += idLength
            val payload = message.copyOfRange(offset, offset + payloadLength)
            offset += payloadLength

            records += NdefRecord(tnf, type, id, payload)
            if (messageEnd) {
                sawEnd = true
                break
            }
        }
        require(sawEnd) { "NDEF message missing ME flag" }
        return records
    }

    private fun extractBleServiceUuid(bleOobPayload: ByteArray): UUID {
        var offset = 0
        while (offset < bleOobPayload.size) {
            val length = bleOobPayload[offset++].toInt() and 0xFF
            if (length == 0) break
            require(offset + length <= bleOobPayload.size) { "Truncated BLE OOB AD structure" }
            val adType = bleOobPayload[offset].toInt() and 0xFF
            if ((adType == 0x06 || adType == 0x07) && length >= 17) {
                val uuidBytes = bleOobPayload.copyOfRange(offset + 1, offset + 17).reversedArray()
                val bb = ByteBuffer.wrap(uuidBytes).order(ByteOrder.BIG_ENDIAN)
                return UUID(bb.long, bb.long)
            }
            offset += length
        }
        throw IllegalArgumentException("BLE OOB carrier record missing 128-bit Service UUID")
    }
}

/**
 * Android NFC Reader Mode callback reading ISO/IEC 18013-5 NDEF Handover Select via ISO-DEP.
 */
class Iso18013NfcReader(
    private val onHandoverSelect: (Iso18013HandoverSelect) -> Unit,
    private val onError: (Throwable) -> Unit,
) : NfcAdapter.ReaderCallback {
    fun enable(activity: Activity): Boolean {
        val adapter = NfcAdapter.getDefaultAdapter(activity) ?: return false
        if (!adapter.isEnabled) return false
        adapter.enableReaderMode(
            activity,
            this,
            NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
            null,
        )
        return true
    }

    fun disable(activity: Activity) {
        NfcAdapter.getDefaultAdapter(activity)?.disableReaderMode(activity)
    }

    override fun onTagDiscovered(tag: Tag) {
        val isoDep = IsoDep.get(tag)
        if (isoDep == null) {
            onError(IllegalStateException("Discovered NFC tag does not support ISO-DEP"))
            return
        }
        try {
            isoDep.connect()
            isoDep.timeout = 5_000
            val handover = Iso18013NfcApduExchange.readHandoverSelect { command ->
                isoDep.transceive(command)
            }
            onHandoverSelect(handover)
        } catch (error: Throwable) {
            onError(error)
        } finally {
            runCatching { isoDep.close() }
        }
    }
}
