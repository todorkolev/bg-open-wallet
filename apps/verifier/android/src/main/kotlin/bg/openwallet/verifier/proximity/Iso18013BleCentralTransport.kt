package bg.openwallet.verifier.proximity

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * ISO/IEC 18013-5 §8.3.3.1.1.4 Peripheral Server Mode GATT UUIDs and Central client framing.
 */
object Iso18013BleCentralFramer {
    val STATE_UUID: UUID = UUID.fromString("00000001-A123-48CE-896B-4C76973373E6")
    val CLIENT2SERVER_UUID: UUID = UUID.fromString("00000002-A123-48CE-896B-4C76973373E6")
    val SERVER2CLIENT_UUID: UUID = UUID.fromString("00000003-A123-48CE-896B-4C76973373E6")
    val IDENT_UUID: UUID = UUID.fromString("00000005-A123-48CE-896B-4C76973373E6")
    val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805F9B34FB")

    const val STATE_START: Byte = 0x01
    const val STATE_END: Byte = 0x02

    const val CHUNK_MORE: Byte = 0x01
    const val CHUNK_LAST: Byte = 0x00

    const val MIN_MTU: Int = 23
    const val MAX_ATT_PAYLOAD: Int = 512
    const val MAX_MESSAGE_BYTES: Int = 256 * 1024
    const val IDENT_LENGTH: Int = 16

    private val BLE_IDENT_INFO = "BLEIdent".toByteArray(Charsets.UTF_8)

    fun chunk(payload: ByteArray, mtu: Int = 512): List<ByteArray> {
        require(payload.isNotEmpty()) { "BLE request payload must not be empty" }
        require(payload.size <= MAX_MESSAGE_BYTES) {
            "BLE request exceeds maximum allowed size of $MAX_MESSAGE_BYTES bytes"
        }
        require(mtu >= MIN_MTU) { "BLE MTU must be at least $MIN_MTU bytes" }

        val maxFrameBytes = minOf(mtu - 3, MAX_ATT_PAYLOAD)
        val maxDataBytes = maxFrameBytes - 1
        val frames = ArrayList<ByteArray>((payload.size + maxDataBytes - 1) / maxDataBytes)
        var offset = 0
        while (offset < payload.size) {
            val remaining = payload.size - offset
            val length = minOf(maxDataBytes, remaining)
            val isLast = offset + length >= payload.size
            val frame = ByteArray(1 + length)
            frame[0] = if (isLast) CHUNK_LAST else CHUNK_MORE
            System.arraycopy(payload, offset, frame, 1, length)
            frames += frame
            offset += length
        }
        return frames
    }

    fun deriveExpectedBleIdent(eDeviceKeyBytes: ByteArray): ByteArray {
        require(eDeviceKeyBytes.isNotEmpty()) { "eDeviceKeyBytes must not be empty" }
        val prk = hmacSha256(ByteArray(32), eDeviceKeyBytes)
        val expandInput = ByteArray(BLE_IDENT_INFO.size + 1)
        System.arraycopy(BLE_IDENT_INFO, 0, expandInput, 0, BLE_IDENT_INFO.size)
        expandInput[expandInput.lastIndex] = 0x01
        val okm = hmacSha256(prk, expandInput)
        val ident = okm.copyOf(IDENT_LENGTH)
        prk.fill(0)
        okm.fill(0)
        return ident
    }

    fun verifyBleIdent(receivedIdent: ByteArray, eDeviceKeyBytes: ByteArray): Boolean {
        if (receivedIdent.size != IDENT_LENGTH) return false
        val expected = deriveExpectedBleIdent(eDeviceKeyBytes)
        return try {
            MessageDigest.isEqual(receivedIdent, expected)
        } finally {
            expected.fill(0)
        }
    }

    fun requireDeviceEngagementVersion(deviceEngagementCbor: ByteArray) {
        val cursor = CborSliceCursor(deviceEngagementCbor)
        val entries = cursor.readHead(5)
        var versionSeen = false
        repeat(entries) {
            if (cursor.readIntOrSkip() == 0) {
                require(!versionSeen) { "Duplicate DeviceEngagement version" }
                cursor.expectVersion()
                versionSeen = true
            } else {
                cursor.skipItem(0)
            }
        }
        require(versionSeen && cursor.position == deviceEngagementCbor.size) {
            "Missing DeviceEngagement version or trailing CBOR"
        }
    }

    /**
     * Extracts `DeviceEngagement[1][1]` (`#6.24(bstr .cbor EDeviceKey)` raw CBOR bytes including
     * Tag 24 `0xD8 0x18`) from an ISO/IEC 18013-5 §8.2.1 `DeviceEngagement` CBOR map.
     */
    fun extractEDeviceKeyBytes(deviceEngagementCbor: ByteArray): ByteArray {
        require(deviceEngagementCbor.isNotEmpty()) { "DeviceEngagement CBOR must not be empty" }
        val cursor = CborSliceCursor(deviceEngagementCbor)
        val mapEntries = cursor.readHead(5)
        repeat(mapEntries) {
            val key = cursor.readIntOrSkip()
            if (key == 1) {
                val secLen = cursor.readHead(4)
                require(secLen == 2) { "DeviceEngagement Security array must have 2 elements" }
                val cipherSuite = cursor.readIntOrSkip()
                require(cipherSuite == 1) { "Unsupported ISO 18013-5 cipher suite: $cipherSuite" }
                val tagStart = cursor.position
                val tagByte0 = cursor.peekByte()
                require(tagByte0 == 0xD8) { "EDeviceKeyBytes must be CBOR Tag 24 (0xD8 0x18)" }
                cursor.skipItem(0)
                val tagEnd = cursor.position
                val slice = deviceEngagementCbor.copyOfRange(tagStart, tagEnd)
                require(slice.size >= 4 && slice[0] == 0xD8.toByte() && slice[1] == 0x18.toByte()) {
                    "EDeviceKeyBytes missing Tag 24 prefix"
                }
                val innerMajor = (slice[2].toInt() and 0xFF) ushr 5
                require(innerMajor == 2) { "EDeviceKeyBytes Tag 24 must wrap a CBOR byte string" }
                return slice
            } else {
                cursor.skipItem(0)
            }
        }
        throw IllegalArgumentException("DeviceEngagement CBOR missing Security field (key 1)")
    }

    /**
     * Extracts the 128-bit BLE Peripheral Server Mode service UUID (`DeviceRetrievalMethods` entry
     * with type `2`, version `1`, option `0 == true`, and option key `10`) from a `DeviceEngagement`
     * CBOR map.
     */
    fun extractBleServiceUuid(deviceEngagementCbor: ByteArray): UUID {
        require(deviceEngagementCbor.isNotEmpty()) { "DeviceEngagement CBOR must not be empty" }
        val cursor = CborSliceCursor(deviceEngagementCbor)
        val mapEntries = cursor.readHead(5)
        repeat(mapEntries) {
            val key = cursor.readIntOrSkip()
            if (key == 2) {
                val methodsCount = cursor.readHead(4)
                repeat(methodsCount) {
                    val methodLen = cursor.readHead(4)
                    require(methodLen == 3) { "DeviceRetrievalMethod must have 3 elements" }
                    val type = cursor.readIntOrSkip()
                    val version = cursor.readIntOrSkip()
                    if (type == 2 && version == 1) {
                        val optCount = cursor.readHead(5)
                        var peripheralServerSupported: Boolean? = null
                        var uuid: UUID? = null
                        repeat(optCount) {
                            val optKey = cursor.readIntOrSkip()
                            when (optKey) {
                                0 -> {
                                    require(peripheralServerSupported == null) { "Duplicate BLE peripheral-server option" }
                                    peripheralServerSupported = cursor.readBoolean()
                                }
                                10 -> {
                                    require(uuid == null) { "Duplicate BLE peripheral-server UUID option" }
                                    val uuidBytes = cursor.readBytes()
                                    require(uuidBytes.size == 16) { "BLE service UUID must be 16 bytes" }
                                    val bb = ByteBuffer.wrap(uuidBytes)
                                    uuid = UUID(bb.long, bb.long)
                                }
                                else -> cursor.skipItem(0)
                            }
                        }
                        if (peripheralServerSupported == true && uuid != null) {
                            return uuid
                        }
                    } else {
                        cursor.skipItem(0)
                    }
                }
            } else {
                cursor.skipItem(0)
            }
        }
        throw IllegalArgumentException(
            "DeviceEngagement CBOR missing BLE Peripheral Server Mode (option 0 == true and option 10 UUID)",
        )
    }

    private class CborSliceCursor(private val source: ByteArray) {
        var position: Int = 0
            private set

        fun peekByte(): Int {
            require(position < source.size) { "Unexpected end of CBOR input" }
            return source[position].toInt() and 0xFF
        }

        private fun nextByte(): Int = peekByte().also { position++ }

        fun readHead(expectedMajor: Int): Int {
            val head = nextByte()
            require(head ushr 5 == expectedMajor) { "Unexpected CBOR major type" }
            return readLength(head and 0x1F)
        }

        private fun readLength(ai: Int): Int = when (ai) {
            in 0..23 -> ai
            24 -> nextByte()
            25 -> (nextByte() shl 8) or nextByte()
            26 -> {
                val len = ((nextByte().toLong() and 0xFFL) shl 24) or
                    ((nextByte().toLong() and 0xFFL) shl 16) or
                    ((nextByte().toLong() and 0xFFL) shl 8) or
                    (nextByte().toLong() and 0xFFL)
                require(len in 0L..MAX_MESSAGE_BYTES.toLong()) { "CBOR length out of bounds: $len" }
                len.toInt()
            }
            else -> throw IllegalArgumentException("Unsupported CBOR additional info: $ai")
        }

        fun readIntOrSkip(): Int? {
            val major = peekByte() ushr 5
            return when (major) {
                0 -> readHead(0)
                1 -> -1 - readHead(1)
                else -> {
                    skipItem(0)
                    null
                }
            }
        }

        fun expectVersion() {
            require(readHead(3) == 3 && nextByte() == '1'.code && nextByte() == '.'.code && nextByte() == '0'.code) {
                "Unsupported DeviceEngagement version"
            }
        }

        fun readBytes(): ByteArray {
            val len = readHead(2)
            require(len in 0..(source.size - position)) { "Truncated CBOR byte string" }
            return source.copyOfRange(position, position + len).also { position += len }
        }

        fun readBoolean(): Boolean = when (nextByte()) {
            0xF5 -> true
            0xF4 -> false
            else -> throw IllegalArgumentException("Expected CBOR boolean")
        }

        fun skipItem(depth: Int) {
            require(depth <= 16) { "CBOR nesting too deep" }
            val head = nextByte()
            val major = head ushr 5
            val ai = head and 0x1F
            when (major) {
                0, 1 -> readLength(ai)
                2, 3 -> {
                    val len = readLength(ai)
                    require(len in 0..(source.size - position)) { "Truncated CBOR string" }
                    position += len
                }
                4 -> {
                    val count = readLength(ai)
                    repeat(count) { skipItem(depth + 1) }
                }
                5 -> {
                    val count = readLength(ai)
                    repeat(count) {
                        skipItem(depth + 1)
                        skipItem(depth + 1)
                    }
                }
                6 -> {
                    readLength(ai)
                    skipItem(depth + 1)
                }
                7 -> {
                    when (ai) {
                        in 0..23 -> Unit
                        24 -> nextByte()
                        25 -> repeat(2) { nextByte() }
                        26 -> repeat(4) { nextByte() }
                        27 -> repeat(8) { nextByte() }
                        else -> throw IllegalArgumentException("Unsupported CBOR simple/float info: $ai")
                    }
                }
            }
        }
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    class Reassembler(private val maxBytes: Int = MAX_MESSAGE_BYTES) {
        init {
            require(maxBytes in 1..MAX_MESSAGE_BYTES) { "maxBytes must be in 1..$MAX_MESSAGE_BYTES" }
        }

        private val buffer = ByteArrayOutputStream()
        private var totalBytes = 0

        fun append(frame: ByteArray): ByteArray? {
            if (frame.size < 2) {
                reset()
                throw IllegalArgumentException("Malformed BLE response frame")
            }
            val marker = frame[0]
            if (marker != CHUNK_MORE && marker != CHUNK_LAST) {
                reset()
                throw IllegalArgumentException("Malformed BLE frame marker: 0x%02x".format(marker))
            }
            val dataLength = frame.size - 1
            if (totalBytes + dataLength > maxBytes) {
                reset()
                throw IllegalArgumentException("BLE response exceeds maximum allowed size of $maxBytes bytes")
            }
            buffer.write(frame, 1, dataLength)
            totalBytes += dataLength
            if (marker == CHUNK_LAST) {
                val assembled = buffer.toByteArray()
                reset()
                return assembled
            }
            return null
        }

        fun reset() {
            totalBytes = 0
            buffer.reset()
        }
    }
}

/**
 * Real Android BLE GATT Central client for ISO/IEC 18013-5 in-person verifier sessions.
 */
class Iso18013BleCentralTransport(
    private val context: Context,
    private val serviceUuid: UUID,
    expectedIdent: ByteArray,
    private val listener: Listener,
) {
    interface Listener {
        fun onConnected()
        fun onResponseReceived(payload: ByteArray)
        fun onDisconnected()
        fun onError(error: Throwable)
    }

    init {
        require(expectedIdent.size == Iso18013BleCentralFramer.IDENT_LENGTH) {
            "Expected BLE Ident must be ${Iso18013BleCentralFramer.IDENT_LENGTH} bytes"
        }
    }

    private val expectedIdentBytes = expectedIdent.copyOf()
    private val lock = Any()
    private val reassembler = Iso18013BleCentralFramer.Reassembler()
    private val outgoingQueue = ArrayDeque<ByteArray>()

    @Volatile
    private var negotiatedMtu: Int = Iso18013BleCentralFramer.MIN_MTU

    private var scanner: BluetoothLeScanner? = null
    private var bluetoothGatt: BluetoothGatt? = null
    private var stateCharacteristic: BluetoothGattCharacteristic? = null
    private var client2ServerCharacteristic: BluetoothGattCharacteristic? = null
    private var server2ClientCharacteristic: BluetoothGattCharacteristic? = null
    private var scanning = false
    private var connecting = false
    private var closed = false
    private var awaitingStartAck = false
    private var writeInFlight = false
    private var pendingDescriptorStep = 0

    private val scanCallback = object : ScanCallback() {
        @SuppressLint("MissingPermission")
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val shouldConnect = synchronized(lock) {
                if (closed || connecting) {
                    false
                } else {
                    connecting = true
                    scanning = false
                    true
                }
            }
            if (!shouldConnect) return
            runCatching { scanner?.stopScan(this) }
            connectDevice(result.device)
        }

        override fun onScanFailed(errorCode: Int) {
            val shouldNotify = synchronized(lock) {
                scanning = false
                !closed
            }
            if (shouldNotify) {
                listener.onError(IllegalStateException("BLE scan failed with code $errorCode"))
            }
        }
    }

    private val gattCallback = object : BluetoothGattCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            if (synchronized(lock) { closed }) {
                runCatching { gatt.disconnect(); gatt.close() }
                return
            }
            if (status != BluetoothGatt.GATT_SUCCESS) {
                close()
                listener.onError(IllegalStateException("BLE GATT connection status $status"))
                return
            }
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                try {
                    if (!gatt.requestMtu(Iso18013BleCentralFramer.MAX_ATT_PAYLOAD + 3)) {
                        gatt.discoverServices()
                    }
                } catch (error: SecurityException) {
                    close()
                    listener.onError(error)
                }
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                close()
                listener.onDisconnected()
            }
        }

        @SuppressLint("MissingPermission")
        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            if (synchronized(lock) { closed }) return
            if (status == BluetoothGatt.GATT_SUCCESS && mtu >= Iso18013BleCentralFramer.MIN_MTU) {
                negotiatedMtu = mtu
            }
            try {
                gatt.discoverServices()
            } catch (error: SecurityException) {
                close()
                listener.onError(error)
            }
        }

        @SuppressLint("MissingPermission")
        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (synchronized(lock) { closed }) return
            if (status != BluetoothGatt.GATT_SUCCESS) {
                close()
                listener.onError(IllegalStateException("BLE service discovery failed with status $status"))
                return
            }
            val service = gatt.getService(serviceUuid)
            val stateChar = service?.getCharacteristic(Iso18013BleCentralFramer.STATE_UUID)
            val c2sChar = service?.getCharacteristic(Iso18013BleCentralFramer.CLIENT2SERVER_UUID)
            val s2cChar = service?.getCharacteristic(Iso18013BleCentralFramer.SERVER2CLIENT_UUID)
            val identChar = service?.getCharacteristic(Iso18013BleCentralFramer.IDENT_UUID)
            if (stateChar == null || c2sChar == null || s2cChar == null || identChar == null) {
                close()
                listener.onError(IllegalStateException("Missing required ISO 18013-5 BLE GATT characteristics"))
                return
            }
            synchronized(lock) {
                if (closed) return
                stateCharacteristic = stateChar
                client2ServerCharacteristic = c2sChar
                server2ClientCharacteristic = s2cChar
            }
            val readStarted = try {
                gatt.readCharacteristic(identChar)
            } catch (error: SecurityException) {
                close()
                listener.onError(error)
                return
            }
            if (!readStarted) {
                close()
                listener.onError(IllegalStateException("Failed to initiate BLE Ident read"))
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int,
        ) {
            handleIdentRead(gatt, characteristic, value, status)
        }

        @SuppressLint("MissingPermission")
        @Deprecated("Deprecated in API 33")
        @Suppress("DEPRECATION")
        override fun onCharacteristicRead(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                handleIdentRead(gatt, characteristic, characteristic.value ?: ByteArray(0), status)
            }
        }

        @SuppressLint("MissingPermission")
        override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            if (synchronized(lock) { closed }) return
            if (status != BluetoothGatt.GATT_SUCCESS) {
                close()
                listener.onError(IllegalStateException("Failed to enable BLE notifications ($status)"))
                return
            }
            val step = synchronized(lock) { pendingDescriptorStep }
            if (step == 1) {
                val s2c = synchronized(lock) {
                    if (closed) null else {
                        pendingDescriptorStep = 2
                        server2ClientCharacteristic
                    }
                } ?: return
                enableNotifications(gatt, s2c)
            } else {
                val state = synchronized(lock) {
                    if (closed) null else {
                        awaitingStartAck = true
                        stateCharacteristic
                    }
                } ?: return
                val writeStarted = try {
                    writeCharacteristic(gatt, state, byteArrayOf(Iso18013BleCentralFramer.STATE_START))
                } catch (error: SecurityException) {
                    close()
                    listener.onError(error)
                    return
                }
                if (!writeStarted) {
                    close()
                    listener.onError(IllegalStateException("Failed to write ISO 18013-5 BLE STATE_START"))
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            handleCharacteristicWriteComplete(
                characteristicUuid = characteristic.uuid,
                status = status,
                writeNextChunk = { chunk ->
                    val c2s = synchronized(lock) { client2ServerCharacteristic }
                    c2s != null && writeCharacteristic(gatt, c2s, chunk)
                },
            )
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            handleIncomingNotification(characteristic.uuid, value)
        }

        @Deprecated("Deprecated in API 33")
        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                handleIncomingNotification(characteristic.uuid, characteristic.value ?: ByteArray(0))
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun startScan() {
        val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            ?: throw IllegalStateException("BluetoothManager unavailable")
        val adapter = manager.adapter ?: throw IllegalStateException("BluetoothAdapter unavailable")
        check(adapter.isEnabled) { "Bluetooth adapter is disabled" }
        val leScanner = adapter.bluetoothLeScanner
            ?: throw IllegalStateException("BluetoothLeScanner unavailable")

        synchronized(lock) {
            check(!closed) { "BLE Central transport has already been closed" }
            scanner = leScanner
            scanning = true
            connecting = false
        }

        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(serviceUuid))
            .build()
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        try {
            leScanner.startScan(listOf(filter), settings, scanCallback)
        } catch (error: SecurityException) {
            close()
            throw error
        }
    }

    @SuppressLint("MissingPermission")
    fun sendRequest(payload: ByteArray): Boolean {
        val gatt = synchronized(lock) {
            if (closed) return false
            bluetoothGatt
        } ?: return false
        return try {
            enqueueRequest(payload, negotiatedMtu) { chunk ->
                val c2s = synchronized(lock) { client2ServerCharacteristic }
                c2s != null && writeCharacteristic(gatt, c2s, chunk)
            }
        } catch (error: SecurityException) {
            close()
            listener.onError(error)
            false
        }
    }

    @SuppressLint("MissingPermission")
    fun close() {
        val currentScanner: BluetoothLeScanner?
        val currentGatt: BluetoothGatt?
        val stateChar: BluetoothGattCharacteristic?
        val wasScanning: Boolean
        synchronized(lock) {
            closed = true
            currentScanner = scanner
            currentGatt = bluetoothGatt
            stateChar = stateCharacteristic
            wasScanning = scanning
            scanner = null
            bluetoothGatt = null
            stateCharacteristic = null
            client2ServerCharacteristic = null
            server2ClientCharacteristic = null
            scanning = false
            connecting = false
            awaitingStartAck = false
            writeInFlight = false
            pendingDescriptorStep = 0
            negotiatedMtu = Iso18013BleCentralFramer.MIN_MTU
            while (outgoingQueue.isNotEmpty()) {
                outgoingQueue.removeFirst().fill(0)
            }
            reassembler.reset()
        }
        if (wasScanning) {
            runCatching { currentScanner?.stopScan(scanCallback) }
        }
        if (currentGatt != null && stateChar != null) {
            runCatching { writeCharacteristic(currentGatt, stateChar, byteArrayOf(Iso18013BleCentralFramer.STATE_END)) }
        }
        runCatching { currentGatt?.disconnect() }
        runCatching { currentGatt?.close() }
        expectedIdentBytes.fill(0)
    }

    @SuppressLint("MissingPermission")
    private fun connectDevice(device: BluetoothDevice) {
        if (synchronized(lock) { closed }) return
        val gatt = try {
            device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
        } catch (error: SecurityException) {
            close()
            listener.onError(error)
            return
        }
        val shouldAbort = synchronized(lock) {
            if (closed) {
                true
            } else {
                bluetoothGatt = gatt
                false
            }
        }
        if (shouldAbort) {
            runCatching { gatt?.disconnect() }
            runCatching { gatt?.close() }
        }
    }

    @SuppressLint("MissingPermission")
    private fun handleIdentRead(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
        status: Int,
    ) {
        if (characteristic.uuid != Iso18013BleCentralFramer.IDENT_UUID) return
        val identMatches = synchronized(lock) {
            if (closed) return
            status == BluetoothGatt.GATT_SUCCESS && MessageDigest.isEqual(value, expectedIdentBytes)
        }
        if (!identMatches) {
            close()
            listener.onError(SecurityException("ISO 18013-5 BLE Ident verification failed"))
            return
        }
        val state = synchronized(lock) {
            if (closed) null else {
                pendingDescriptorStep = 1
                stateCharacteristic
            }
        } ?: return
        enableNotifications(gatt, state)
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun enableNotifications(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
        val registered = try {
            gatt.setCharacteristicNotification(characteristic, true)
        } catch (error: SecurityException) {
            close()
            listener.onError(error)
            return
        }
        if (!registered) {
            close()
            listener.onError(IllegalStateException("Failed to register local BLE notification callback"))
            return
        }
        val cccd = characteristic.getDescriptor(Iso18013BleCentralFramer.CCCD_UUID)
        if (cccd == null) {
            close()
            listener.onError(IllegalStateException("Missing CCCD descriptor on BLE characteristic ${characteristic.uuid}"))
            return
        }
        val started = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                gatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) == BluetoothStatusCodes.SUCCESS
            } else {
                cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                gatt.writeDescriptor(cccd)
            }
        } catch (error: SecurityException) {
            close()
            listener.onError(error)
            return
        }
        if (!started) {
            close()
            listener.onError(IllegalStateException("Failed to write BLE CCCD descriptor"))
        }
    }

    internal fun markAwaitingStartAckForTest() {
        synchronized(lock) { awaitingStartAck = true }
    }

    internal fun enqueueRequest(
        payload: ByteArray,
        mtu: Int = negotiatedMtu,
        writeFirstChunk: (ByteArray) -> Boolean,
    ): Boolean {
        val chunks = Iso18013BleCentralFramer.chunk(payload, mtu)
        val firstChunk: ByteArray = synchronized(lock) {
            if (closed || writeInFlight || outgoingQueue.isNotEmpty()) {
                return false
            }
            chunks.forEach(outgoingQueue::addLast)
            writeInFlight = true
            outgoingQueue.removeFirst()
        }
        val sent = try {
            writeFirstChunk(firstChunk)
        } finally {
            firstChunk.fill(0)
        }
        if (!sent) {
            synchronized(lock) {
                while (outgoingQueue.isNotEmpty()) {
                    outgoingQueue.removeFirst().fill(0)
                }
                writeInFlight = false
            }
            return false
        }
        return true
    }

    internal fun handleCharacteristicWriteComplete(
        characteristicUuid: UUID,
        status: Int,
        writeNextChunk: (ByteArray) -> Boolean,
    ) {
        if (synchronized(lock) { closed }) return
        if (status != BluetoothGatt.GATT_SUCCESS) {
            close()
            listener.onError(IllegalStateException("BLE characteristic write failed ($status)"))
            return
        }
        when (characteristicUuid) {
            Iso18013BleCentralFramer.STATE_UUID -> {
                val notifyConnected = synchronized(lock) {
                    if (awaitingStartAck && !closed) {
                        awaitingStartAck = false
                        true
                    } else {
                        false
                    }
                }
                if (notifyConnected) {
                    listener.onConnected()
                }
            }
            Iso18013BleCentralFramer.CLIENT2SERVER_UUID -> {
                val nextChunk = synchronized(lock) {
                    if (closed) {
                        null
                    } else {
                        val next = outgoingQueue.removeFirstOrNull()
                        if (next == null) {
                            writeInFlight = false
                        }
                        next
                    }
                } ?: return
                val sent = try {
                    writeNextChunk(nextChunk)
                } catch (error: SecurityException) {
                    close()
                    listener.onError(error)
                    return
                } finally {
                    nextChunk.fill(0)
                }
                if (!sent) {
                    close()
                    listener.onError(IllegalStateException("Failed to write queued BLE Client2Server chunk"))
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun writeCharacteristic(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ): Boolean = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        gatt.writeCharacteristic(
            characteristic,
            value,
            BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE,
        ) == BluetoothStatusCodes.SUCCESS
    } else {
        characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
        characteristic.value = value
        gatt.writeCharacteristic(characteristic)
    }

    private fun handleIncomingNotification(uuid: UUID, value: ByteArray) {
        if (synchronized(lock) { closed }) return
        when (uuid) {
            Iso18013BleCentralFramer.STATE_UUID -> {
                if (value.singleOrNull() == Iso18013BleCentralFramer.STATE_END) {
                    close()
                    listener.onDisconnected()
                }
            }
            Iso18013BleCentralFramer.SERVER2CLIENT_UUID -> {
                try {
                    val assembled = synchronized(lock) { reassembler.append(value) }
                    if (assembled != null) {
                        listener.onResponseReceived(assembled)
                    }
                } catch (error: IllegalArgumentException) {
                    close()
                    listener.onError(error)
                }
            }
        }
    }
}
