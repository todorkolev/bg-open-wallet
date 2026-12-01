package bg.openwallet.synthetic.verifier.proximity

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
    private var pendingDescriptorStep = 0

    private val scanCallback = object : ScanCallback() {
        @SuppressLint("MissingPermission")
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val shouldConnect = synchronized(lock) {
                if (connecting) {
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
            synchronized(lock) { scanning = false }
            listener.onError(IllegalStateException("BLE scan failed with code $errorCode"))
        }
    }

    private val gattCallback = object : BluetoothGattCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                close()
                listener.onError(IllegalStateException("BLE GATT connection status $status"))
                return
            }
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                if (!gatt.requestMtu(Iso18013BleCentralFramer.MAX_ATT_PAYLOAD + 3)) {
                    gatt.discoverServices()
                }
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                close()
                listener.onDisconnected()
            }
        }

        @SuppressLint("MissingPermission")
        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS && mtu >= Iso18013BleCentralFramer.MIN_MTU) {
                negotiatedMtu = mtu
            }
            gatt.discoverServices()
        }

        @SuppressLint("MissingPermission")
        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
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
                stateCharacteristic = stateChar
                client2ServerCharacteristic = c2sChar
                server2ClientCharacteristic = s2cChar
            }
            if (!gatt.readCharacteristic(identChar)) {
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
            if (status != BluetoothGatt.GATT_SUCCESS) {
                close()
                listener.onError(IllegalStateException("Failed to enable BLE notifications ($status)"))
                return
            }
            if (pendingDescriptorStep == 1) {
                pendingDescriptorStep = 2
                val s2c = synchronized(lock) { server2ClientCharacteristic } ?: return
                enableNotifications(gatt, s2c)
            } else {
                val state = synchronized(lock) { stateCharacteristic } ?: return
                writeCharacteristic(gatt, state, byteArrayOf(Iso18013BleCentralFramer.STATE_START))
                listener.onConnected()
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                close()
                listener.onError(IllegalStateException("BLE characteristic write failed ($status)"))
                return
            }
            if (characteristic.uuid == Iso18013BleCentralFramer.CLIENT2SERVER_UUID) {
                drainNextChunk(gatt)
            }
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
        leScanner.startScan(listOf(filter), settings, scanCallback)
    }

    @SuppressLint("MissingPermission")
    fun sendRequest(payload: ByteArray): Boolean {
        val gatt = synchronized(lock) { bluetoothGatt } ?: return false
        val chunks = Iso18013BleCentralFramer.chunk(payload, negotiatedMtu)
        synchronized(lock) {
            outgoingQueue.clear()
            chunks.forEach(outgoingQueue::addLast)
        }
        return drainNextChunk(gatt)
    }

    @SuppressLint("MissingPermission")
    fun close() {
        val currentScanner: BluetoothLeScanner?
        val currentGatt: BluetoothGatt?
        val stateChar: BluetoothGattCharacteristic?
        val wasScanning: Boolean
        synchronized(lock) {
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
            outgoingQueue.clear()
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
        val gatt = device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
        synchronized(lock) { bluetoothGatt = gatt }
    }

    @SuppressLint("MissingPermission")
    private fun handleIdentRead(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
        status: Int,
    ) {
        if (characteristic.uuid != Iso18013BleCentralFramer.IDENT_UUID) return
        if (status != BluetoothGatt.GATT_SUCCESS || !MessageDigest.isEqual(value, expectedIdentBytes)) {
            close()
            listener.onError(SecurityException("ISO 18013-5 BLE Ident verification failed"))
            return
        }
        pendingDescriptorStep = 1
        val state = synchronized(lock) { stateCharacteristic } ?: return
        enableNotifications(gatt, state)
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun enableNotifications(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
        gatt.setCharacteristicNotification(characteristic, true)
        val cccd = characteristic.getDescriptor(Iso18013BleCentralFramer.CCCD_UUID) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            gatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
        } else {
            cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            gatt.writeDescriptor(cccd)
        }
    }

    @SuppressLint("MissingPermission")
    private fun drainNextChunk(gatt: BluetoothGatt): Boolean {
        val next: ByteArray
        val c2s: BluetoothGattCharacteristic
        synchronized(lock) {
            next = outgoingQueue.removeFirstOrNull() ?: return true
            c2s = client2ServerCharacteristic ?: return false
        }
        return writeCharacteristic(gatt, c2s, next)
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
