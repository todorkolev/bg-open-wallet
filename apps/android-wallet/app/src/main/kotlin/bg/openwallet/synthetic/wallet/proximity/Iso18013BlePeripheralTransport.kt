package bg.openwallet.synthetic.wallet.proximity

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import java.io.ByteArrayOutputStream
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * ISO/IEC 18013-5 §8.3.3.1.1.4 Peripheral Server Mode GATT UUIDs and chunk framing.
 */
object Iso18013BleFramer {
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

    /**
     * Splits [payload] into ISO/IEC 18013-5 BLE frames of at most `min(mtu - 3, 512)` bytes,
     * prefixed with `0x01` (more chunks follow) or `0x00` (final chunk).
     */
    fun chunk(payload: ByteArray, mtu: Int = 512): List<ByteArray> {
        require(payload.isNotEmpty()) { "BLE payload must not be empty" }
        require(payload.size <= MAX_MESSAGE_BYTES) {
            "BLE payload exceeds maximum allowed size of $MAX_MESSAGE_BYTES bytes"
        }
        require(mtu >= MIN_MTU) { "BLE MTU must be at least $MIN_MTU bytes" }

        val maxFrameBytes = minOf(mtu - 3, MAX_ATT_PAYLOAD)
        val maxDataBytes = maxFrameBytes - 1
        require(maxDataBytes >= 1) { "Effective BLE chunk payload size must be positive" }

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

    /**
     * Derives the 16-byte ISO/IEC 18013-5 §8.3.3.1.1.3 BLE `Ident` value:
     * `HKDF-SHA256(ikm = eDeviceKeyBytes, salt = 32 zero bytes, info = "BLEIdent", length = 16)`.
     */
    fun deriveBleIdent(eDeviceKeyBytes: ByteArray): ByteArray {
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

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /** Stateful ISO/IEC 18013-5 BLE chunk reassembler with strict upper bound enforcement. */
    class Reassembler(private val maxBytes: Int = MAX_MESSAGE_BYTES) {
        init {
            require(maxBytes in 1..MAX_MESSAGE_BYTES) { "maxBytes must be in 1..$MAX_MESSAGE_BYTES" }
        }

        private val buffer = ByteArrayOutputStream()
        private var totalBytes = 0

        fun append(frame: ByteArray): ByteArray? {
            if (frame.size < 2) {
                reset()
                throw IllegalArgumentException("Malformed BLE frame: expected marker and payload bytes")
            }
            val marker = frame[0]
            if (marker != CHUNK_MORE && marker != CHUNK_LAST) {
                reset()
                throw IllegalArgumentException("Malformed BLE frame marker: 0x%02x".format(marker))
            }
            val dataLength = frame.size - 1
            if (totalBytes + dataLength > maxBytes) {
                reset()
                throw IllegalArgumentException("BLE message exceeds maximum allowed size of $maxBytes bytes")
            }
            buffer.write(frame, 1, dataLength)
            totalBytes += dataLength
            if (marker == CHUNK_LAST) {
                val complete = buffer.toByteArray()
                reset()
                return complete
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
 * Real Android BLE GATT Peripheral Server Mode transport for ISO/IEC 18013-5 in-person presentation.
 */
class Iso18013BlePeripheralTransport(
    private val context: Context,
    private val serviceUuid: UUID,
    identValue: ByteArray,
    private val listener: Listener,
) {
    interface Listener {
        fun onAdvertisingStarted() {}
        fun onSessionStarted(device: BluetoothDevice)
        fun onMessageReceived(device: BluetoothDevice, payload: ByteArray)
        fun onSessionEnded(device: BluetoothDevice?)
        fun onTransportError(error: Throwable)
    }

    init {
        require(identValue.size == Iso18013BleFramer.IDENT_LENGTH) {
            "BLE Ident must be exactly ${Iso18013BleFramer.IDENT_LENGTH} bytes"
        }
    }

    private val identBytes = identValue.copyOf()
    private val lock = Any()
    private val reassembler = Iso18013BleFramer.Reassembler()

    @Volatile
    private var negotiatedMtu: Int = Iso18013BleFramer.MIN_MTU

    private var gattServer: BluetoothGattServer? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var stateCharacteristic: BluetoothGattCharacteristic? = null
    private var server2ClientCharacteristic: BluetoothGattCharacteristic? = null
    private var activeDevice: BluetoothDevice? = null
    private var advertisingActive = false

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
            synchronized(lock) { advertisingActive = true }
            listener.onAdvertisingStarted()
        }

        override fun onStartFailure(errorCode: Int) {
            synchronized(lock) { advertisingActive = false }
            listener.onTransportError(IllegalStateException("BLE advertising failed with code $errorCode"))
        }
    }

    private val gattCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                synchronized(lock) { activeDevice = device }
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                synchronized(lock) {
                    if (activeDevice?.address == device.address) {
                        activeDevice = null
                        reassembler.reset()
                    }
                }
                listener.onSessionEnded(device)
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            if (mtu >= Iso18013BleFramer.MIN_MTU) {
                negotiatedMtu = mtu
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            val server = gattServer ?: return
            if (characteristic.uuid == Iso18013BleFramer.IDENT_UUID) {
                val slice = if (offset in 0..identBytes.size) {
                    identBytes.copyOfRange(offset, identBytes.size)
                } else {
                    ByteArray(0)
                }
                server.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, slice)
            } else {
                server.sendResponse(device, requestId, BluetoothGatt.GATT_READ_NOT_PERMITTED, offset, null)
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val server = gattServer ?: return
            val bytes = value ?: ByteArray(0)
            when (characteristic.uuid) {
                Iso18013BleFramer.STATE_UUID -> {
                    if (responseNeeded) {
                        server.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, null)
                    }
                    when (bytes.singleOrNull()) {
                        Iso18013BleFramer.STATE_START -> {
                            synchronized(lock) {
                                activeDevice = device
                                reassembler.reset()
                            }
                            listener.onSessionStarted(device)
                        }
                        Iso18013BleFramer.STATE_END -> {
                            synchronized(lock) { reassembler.reset() }
                            listener.onSessionEnded(device)
                        }
                        else -> listener.onTransportError(IllegalArgumentException("Invalid ISO 18013-5 BLE State write"))
                    }
                }
                Iso18013BleFramer.CLIENT2SERVER_UUID -> {
                    if (responseNeeded) {
                        server.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, null)
                    }
                    try {
                        val assembled = synchronized(lock) { reassembler.append(bytes) }
                        if (assembled != null) {
                            listener.onMessageReceived(device, assembled)
                        }
                    } catch (error: IllegalArgumentException) {
                        listener.onTransportError(error)
                    }
                }
                else -> {
                    if (responseNeeded) {
                        server.sendResponse(device, requestId, BluetoothGatt.GATT_WRITE_NOT_PERMITTED, offset, null)
                    }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val server = gattServer ?: return
            val status = if (descriptor.uuid == Iso18013BleFramer.CCCD_UUID) {
                BluetoothGatt.GATT_SUCCESS
            } else {
                BluetoothGatt.GATT_WRITE_NOT_PERMITTED
            }
            if (responseNeeded) {
                server.sendResponse(device, requestId, status, offset, null)
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun start() {
        val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            ?: throw IllegalStateException("BluetoothManager unavailable")
        val adapter: BluetoothAdapter = manager.adapter
            ?: throw IllegalStateException("BluetoothAdapter unavailable")
        check(adapter.isEnabled) { "Bluetooth adapter is disabled" }

        val server = manager.openGattServer(context, gattCallback)
            ?: throw IllegalStateException("Failed to open BluetoothGattServer")

        val stateChar = BluetoothGattCharacteristic(
            Iso18013BleFramer.STATE_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        ).apply {
            addDescriptor(
                BluetoothGattDescriptor(
                    Iso18013BleFramer.CCCD_UUID,
                    BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
                ),
            )
        }
        val c2sChar = BluetoothGattCharacteristic(
            Iso18013BleFramer.CLIENT2SERVER_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        )
        val s2cChar = BluetoothGattCharacteristic(
            Iso18013BleFramer.SERVER2CLIENT_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ,
        ).apply {
            addDescriptor(
                BluetoothGattDescriptor(
                    Iso18013BleFramer.CCCD_UUID,
                    BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
                ),
            )
        }
        val identChar = BluetoothGattCharacteristic(
            Iso18013BleFramer.IDENT_UUID,
            BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )

        val service = BluetoothGattService(serviceUuid, BluetoothGattService.SERVICE_TYPE_PRIMARY).apply {
            addCharacteristic(stateChar)
            addCharacteristic(c2sChar)
            addCharacteristic(s2cChar)
            addCharacteristic(identChar)
        }
        check(server.addService(service)) { "Failed to register ISO 18013-5 BLE GATT service" }

        val leAdvertiser = adapter.bluetoothLeAdvertiser
            ?: run {
                server.close()
                throw IllegalStateException("BLE peripheral advertising is not supported on this device")
            }

        synchronized(lock) {
            gattServer = server
            advertiser = leAdvertiser
            stateCharacteristic = stateChar
            server2ClientCharacteristic = s2cChar
        }

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setConnectable(true)
            .setTimeout(0)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(serviceUuid))
            .build()
        leAdvertiser.startAdvertising(settings, data, advertiseCallback)
    }

    @SuppressLint("MissingPermission")
    fun sendMessage(device: BluetoothDevice, payload: ByteArray): Boolean {
        val server = gattServer ?: return false
        val characteristic = server2ClientCharacteristic ?: return false
        val chunks = Iso18013BleFramer.chunk(payload, negotiatedMtu)
        for (chunk in chunks) {
            if (!notifyCharacteristic(server, device, characteristic, chunk)) {
                return false
            }
        }
        return true
    }

    @SuppressLint("MissingPermission")
    fun signalSessionEnd(device: BluetoothDevice? = activeDevice): Boolean {
        val target = device ?: return false
        val server = gattServer ?: return false
        val characteristic = stateCharacteristic ?: return false
        return notifyCharacteristic(server, target, characteristic, byteArrayOf(Iso18013BleFramer.STATE_END))
    }

    @SuppressLint("MissingPermission")
    fun stop() {
        val currentAdvertiser: BluetoothLeAdvertiser?
        val currentServer: BluetoothGattServer?
        val wasAdvertising: Boolean
        synchronized(lock) {
            currentAdvertiser = advertiser
            currentServer = gattServer
            wasAdvertising = advertisingActive
            advertiser = null
            gattServer = null
            stateCharacteristic = null
            server2ClientCharacteristic = null
            activeDevice = null
            advertisingActive = false
            reassembler.reset()
        }
        if (wasAdvertising) {
            runCatching { currentAdvertiser?.stopAdvertising(advertiseCallback) }
        }
        runCatching { currentServer?.close() }
        identBytes.fill(0)
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    private fun notifyCharacteristic(
        server: BluetoothGattServer,
        device: BluetoothDevice,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ): Boolean = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        server.notifyCharacteristicChanged(device, characteristic, false, value) == BluetoothGatt.GATT_SUCCESS
    } else {
        characteristic.value = value
        server.notifyCharacteristicChanged(device, characteristic, false)
    }
}
