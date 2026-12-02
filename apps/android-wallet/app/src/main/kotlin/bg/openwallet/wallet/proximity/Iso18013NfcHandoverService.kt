package bg.openwallet.wallet.proximity

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID

/**
 * Builds NFC Forum Connection Handover v1.5 Handover Select (`Hs`) NDEF messages carrying a
 * Bluetooth LE OOB carrier record and an ISO/IEC 18013-5 DeviceEngagement CBOR record.
 */
object Iso18013NdefHandoverBuilder {
    private const val HANDOVER_VERSION_1_5: Byte = 0x15
    private const val CARRIER_POWER_ACTIVE: Byte = 0x01
    private val TYPE_HANDOVER_SELECT = "Hs".toByteArray(Charsets.US_ASCII)
    private val TYPE_ALTERNATIVE_CARRIER = "ac".toByteArray(Charsets.US_ASCII)
    private val TYPE_BLE_OOB = "application/vnd.bluetooth.le.oob".toByteArray(Charsets.US_ASCII)
    private val TYPE_DEVICE_ENGAGEMENT = "iso.org:18013:deviceengagement".toByteArray(Charsets.US_ASCII)
    private val BLE_CARRIER_ID = "0".toByteArray(Charsets.US_ASCII)
    private val MDOC_RECORD_ID = "mdoc".toByteArray(Charsets.US_ASCII)

    fun buildHandoverSelectNdefMessage(serviceUuid: UUID, deviceEngagementCbor: ByteArray): ByteArray {
        require(deviceEngagementCbor.isNotEmpty()) { "DeviceEngagement CBOR must not be empty" }

        // Alternative Carrier ("ac") record referencing the BLE carrier ID ("0")
        val acPayload = ByteArrayOutputStream().apply {
            write(CARRIER_POWER_ACTIVE.toInt())
            write(BLE_CARRIER_ID.size)
            write(BLE_CARRIER_ID)
            write(1) // 1 auxiliary data reference ("mdoc")
            write(MDOC_RECORD_ID.size)
            write(MDOC_RECORD_ID)
        }.toByteArray()
        val acRecord = encodeNdefRecord(
            messageBegin = true,
            messageEnd = true,
            tnf = 0x01,
            type = TYPE_ALTERNATIVE_CARRIER,
            id = ByteArray(0),
            payload = acPayload,
        )

        val hsPayload = ByteArray(1 + acRecord.size).apply {
            this[0] = HANDOVER_VERSION_1_5
            System.arraycopy(acRecord, 0, this, 1, acRecord.size)
        }
        val hsRecord = encodeNdefRecord(
            messageBegin = true,
            messageEnd = false,
            tnf = 0x01,
            type = TYPE_HANDOVER_SELECT,
            id = ByteArray(0),
            payload = hsPayload,
        )

        // BLE OOB carrier configuration: LE Role (0x1C = 0x00 Peripheral only) + 128-bit Complete UUID (0x07)
        val uuidLittleEndian = ByteBuffer.allocate(16)
            .order(ByteOrder.BIG_ENDIAN)
            .putLong(serviceUuid.mostSignificantBits)
            .putLong(serviceUuid.leastSignificantBits)
            .array()
            .reversedArray()
        val bleOobPayload = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x02, 0x1C, 0x00))
            write(0x11) // length = 1 type byte + 16 UUID bytes
            write(0x07) // Complete List of 128-bit Service Class UUIDs
            write(uuidLittleEndian)
        }.toByteArray()
        val bleRecord = encodeNdefRecord(
            messageBegin = false,
            messageEnd = false,
            tnf = 0x02,
            type = TYPE_BLE_OOB,
            id = BLE_CARRIER_ID,
            payload = bleOobPayload,
        )

        val engagementRecord = encodeNdefRecord(
            messageBegin = false,
            messageEnd = true,
            tnf = 0x04,
            type = TYPE_DEVICE_ENGAGEMENT,
            id = MDOC_RECORD_ID,
            payload = deviceEngagementCbor,
        )

        return ByteArrayOutputStream().apply {
            write(hsRecord)
            write(bleRecord)
            write(engagementRecord)
        }.toByteArray()
    }

    internal fun encodeNdefRecord(
        messageBegin: Boolean,
        messageEnd: Boolean,
        tnf: Int,
        type: ByteArray,
        id: ByteArray,
        payload: ByteArray,
    ): ByteArray {
        val shortRecord = payload.size <= 0xFF
        val hasId = id.isNotEmpty()
        var header = tnf and 0x07
        if (messageBegin) header = header or 0x80
        if (messageEnd) header = header or 0x40
        if (shortRecord) header = header or 0x10
        if (hasId) header = header or 0x08

        return ByteArrayOutputStream().apply {
            write(header)
            write(type.size)
            if (shortRecord) {
                write(payload.size)
            } else {
                write((payload.size ushr 24) and 0xFF)
                write((payload.size ushr 16) and 0xFF)
                write((payload.size ushr 8) and 0xFF)
                write(payload.size and 0xFF)
            }
            if (hasId) {
                write(id.size)
            }
            write(type)
            if (hasId) {
                write(id)
            }
            write(payload)
        }.toByteArray()
    }
}

/**
 * Pure-Kotlin ISO/IEC 7816-4 Type 4 Tag APDU state machine for NFC Forum NDEF handover.
 */
class Iso18013NdefApduProcessor(ndefMessage: ByteArray) {
    companion object {
        val NDEF_APP_AID = byteArrayOf(0xD2.toByte(), 0x76, 0x00, 0x00, 0x85.toByte(), 0x01, 0x01)
        val CC_FILE_ID = byteArrayOf(0xE1.toByte(), 0x03)
        val NDEF_FILE_ID = byteArrayOf(0xE1.toByte(), 0x04)

        val SW_OK = byteArrayOf(0x90.toByte(), 0x00)
        val SW_WRONG_LENGTH = byteArrayOf(0x67, 0x00)
        val SW_CONDITIONS_NOT_SATISFIED = byteArrayOf(0x69, 0x85.toByte())
        val SW_FILE_NOT_FOUND = byteArrayOf(0x6A, 0x82.toByte())
        val SW_WRONG_P1P2 = byteArrayOf(0x6A, 0x86.toByte())
        val SW_INS_NOT_SUPPORTED = byteArrayOf(0x6D, 0x00)

        private const val INS_SELECT: Int = 0xA4
        private const val INS_READ_BINARY: Int = 0xB0

        /** NFC Forum Type 4 Tag v2.0 Capability Container (15 bytes, read-only NDEF file E104). */
        val CAPABILITY_CONTAINER = byteArrayOf(
            0x00, 0x0F, // CCLEN = 15 bytes
            0x20,       // Mapping version 2.0
            0x00, 0xFF.toByte(), // MLe = 255 bytes
            0x00, 0xFF.toByte(), // MLc = 255 bytes
            0x04, 0x06, // NDEF File Control TLV (T=04, L=06)
            0xE1.toByte(), 0x04, // NDEF File Identifier (E104)
            0x7F, 0xFF.toByte(), // Maximum NDEF file size = 32767 bytes
            0x00,       // Read access granted without security
            0xFF.toByte(), // Write access disabled (read-only handover tag)
        )
    }

    init {
        require(ndefMessage.isNotEmpty() && ndefMessage.size <= 0x7FFD) {
            "NDEF handover message must be between 1 and 32765 bytes"
        }
    }

    private enum class SelectedFile { NONE, CC, NDEF }

    private val ndefFile: ByteArray = ByteArray(2 + ndefMessage.size).apply {
        this[0] = ((ndefMessage.size ushr 8) and 0xFF).toByte()
        this[1] = (ndefMessage.size and 0xFF).toByte()
        System.arraycopy(ndefMessage, 0, this, 2, ndefMessage.size)
    }

    private var appSelected = false
    private var selectedFile = SelectedFile.NONE
    private var ndefPayloadFullyRead = false

    val isNdefPayloadFullyRead: Boolean
        get() = ndefPayloadFullyRead

    fun reset() {
        appSelected = false
        selectedFile = SelectedFile.NONE
        ndefPayloadFullyRead = false
    }

    fun processCommandApdu(apdu: ByteArray): ByteArray {
        if (apdu.size < 4) return SW_WRONG_LENGTH
        val ins = apdu[1].toInt() and 0xFF
        val p1 = apdu[2].toInt() and 0xFF
        val p2 = apdu[3].toInt() and 0xFF

        return when (ins) {
            INS_SELECT -> handleSelect(apdu, p1, p2)
            INS_READ_BINARY -> handleReadBinary(apdu, p1, p2)
            else -> SW_INS_NOT_SUPPORTED
        }
    }

    private fun handleSelect(apdu: ByteArray, p1: Int, p2: Int): ByteArray {
        if (apdu.size < 5) return SW_WRONG_LENGTH
        val lc = apdu[4].toInt() and 0xFF
        if (apdu.size != 5 + lc && apdu.size != 5 + lc + 1) return SW_WRONG_LENGTH
        val data = apdu.copyOfRange(5, 5 + lc)

        return when (p1) {
            0x04 -> {
                if (data.contentEquals(NDEF_APP_AID)) {
                    appSelected = true
                    selectedFile = SelectedFile.NONE
                    SW_OK
                } else {
                    appSelected = false
                    selectedFile = SelectedFile.NONE
                    SW_FILE_NOT_FOUND
                }
            }
            0x00 -> {
                if (!appSelected) return SW_CONDITIONS_NOT_SATISFIED
                if (p2 != 0x0C && p2 != 0x00) return SW_WRONG_P1P2
                when {
                    data.contentEquals(CC_FILE_ID) -> {
                        selectedFile = SelectedFile.CC
                        SW_OK
                    }
                    data.contentEquals(NDEF_FILE_ID) -> {
                        selectedFile = SelectedFile.NDEF
                        SW_OK
                    }
                    else -> {
                        selectedFile = SelectedFile.NONE
                        SW_FILE_NOT_FOUND
                    }
                }
            }
            else -> SW_WRONG_P1P2
        }
    }

    private fun handleReadBinary(apdu: ByteArray, p1: Int, p2: Int): ByteArray {
        if (!appSelected || selectedFile == SelectedFile.NONE) return SW_CONDITIONS_NOT_SATISFIED
        if ((p1 and 0x80) != 0) return SW_WRONG_P1P2

        val requested = when {
            apdu.size == 5 -> {
                val rawLe = apdu[4].toInt() and 0xFF
                if (rawLe == 0) 256 else rawLe
            }
            apdu.size == 7 && apdu[4] == 0x00.toByte() -> {
                val extLe = ((apdu[5].toInt() and 0xFF) shl 8) or (apdu[6].toInt() and 0xFF)
                if (extLe == 0) 65536 else extLe
            }
            else -> return SW_WRONG_LENGTH
        }

        val target = when (selectedFile) {
            SelectedFile.CC -> CAPABILITY_CONTAINER
            SelectedFile.NDEF -> ndefFile
            SelectedFile.NONE -> return SW_CONDITIONS_NOT_SATISFIED
        }

        val offset = (p1 shl 8) or p2
        if (offset > target.size) return SW_WRONG_P1P2

        val available = target.size - offset
        val length = minOf(requested, available)
        val response = ByteArray(length + 2)
        if (length > 0) {
            System.arraycopy(target, offset, response, 0, length)
        }
        if (selectedFile == SelectedFile.NDEF && length > 0 && offset + length >= ndefFile.size && offset + length > 2) {
            ndefPayloadFullyRead = true
        }
        response[length] = SW_OK[0]
        response[length + 1] = SW_OK[1]
        return response
    }
}

/**
 * Android Host Card Emulation (HCE) service for ISO/IEC 18013-5 NFC Type 4 Tag NDEF handover.
 */
class Iso18013NfcHandoverService : HostApduService() {
    companion object {
        private val lock = Any()
        @Volatile
        private var activeProcessor: Iso18013NdefApduProcessor? = null
        private var activeHandoverSelectBytes: ByteArray? = null
        @Volatile
        private var handoverReadByPeer: Boolean = false

        fun setActiveHandover(serviceUuid: UUID, deviceEngagementCbor: ByteArray): ByteArray {
            val ndefMessage = Iso18013NdefHandoverBuilder.buildHandoverSelectNdefMessage(serviceUuid, deviceEngagementCbor)
            synchronized(lock) {
                activeHandoverSelectBytes?.fill(0)
                activeHandoverSelectBytes = ndefMessage.copyOf()
                activeProcessor = Iso18013NdefApduProcessor(ndefMessage)
                handoverReadByPeer = false
            }
            return ndefMessage
        }

        fun clearActiveHandover() {
            synchronized(lock) {
                activeProcessor?.reset()
                activeProcessor = null
                activeHandoverSelectBytes?.fill(0)
                activeHandoverSelectBytes = null
                handoverReadByPeer = false
            }
        }

        internal fun activeHandoverSelectIfRead(): ByteArray? = synchronized(lock) {
            if (handoverReadByPeer) activeHandoverSelectBytes?.copyOf() else null
        }

        internal fun processApduLocked(apdu: ByteArray): ByteArray = synchronized(lock) {
            val processor = activeProcessor ?: return@synchronized Iso18013NdefApduProcessor.SW_FILE_NOT_FOUND
            val response = processor.processCommandApdu(apdu)
            if (processor.isNdefPayloadFullyRead) {
                handoverReadByPeer = true
            }
            response
        }

        internal fun hasActiveHandover(): Boolean = synchronized(lock) { activeProcessor != null }
    }

    override fun processCommandApdu(commandApdu: ByteArray?, extras: Bundle?): ByteArray {
        val apdu = commandApdu ?: return Iso18013NdefApduProcessor.SW_WRONG_LENGTH
        return processApduLocked(apdu)
    }

    override fun onDeactivated(reason: Int) {
        synchronized(lock) { activeProcessor?.reset() }
    }
}
