package bg.openwallet.wallet.proximity

import android.bluetooth.BluetoothDevice
import android.content.Context
import android.nfc.NfcAdapter
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class RadioChannelStatus {
    IDLE,
    ACTIVE,
    UNAVAILABLE,
    PERMISSION_REQUIRED,
}

data class ProximityRadioState(
    val bleStatus: RadioChannelStatus = RadioChannelStatus.IDLE,
    val nfcStatus: RadioChannelStatus = RadioChannelStatus.IDLE,
    val cameraStatus: RadioChannelStatus = RadioChannelStatus.IDLE,
    val scannedUri: String? = null,
)

internal interface ProximityUiHost {
    val radioState: StateFlow<ProximityRadioState>
    fun onStartHolderPresentation(engagement: WalletOwnedMdocEngagement)
    fun onStopPresentation()
    fun onTriggerQrScan(onScanned: (ParsedEngagementUri) -> Unit)
    fun onStopQrScan()

    companion object {
        val NoOp: ProximityUiHost = object : ProximityUiHost {
            override val radioState: StateFlow<ProximityRadioState> = MutableStateFlow(ProximityRadioState())
            override fun onStartHolderPresentation(engagement: WalletOwnedMdocEngagement) {}
            override fun onStopPresentation() {}
            override fun onTriggerQrScan(onScanned: (ParsedEngagementUri) -> Unit) {}
            override fun onStopQrScan() {}
        }
    }
}

/**
 * Activity-owned controller coordinating ISO/IEC 18013-5 BLE GATT peripheral advertising,
 * NFC HCE Type 4 Tag handover binding, and Camera2 QR engagement scanning.
 */
class ProximityRadioController(
    private val context: Context,
) {
    private val lock = Any()
    private var bleTransport: Iso18013BlePeripheralTransport? = null
    private var qrScanner: CameraQrEngagementScanner? = null
    private var activeEngagementBytes: ByteArray? = null

    private val _state = MutableStateFlow(ProximityRadioState())
    val state: StateFlow<ProximityRadioState> = _state.asStateFlow()

    fun startPresentation(
        engagement: WalletOwnedMdocEngagement,
        hasBlePermissions: Boolean,
        onIncomingRequest: ((ByteArray) -> Unit)? = null,
    ) {
        stopPresentation()
        val serviceUuid = UUID.fromString(engagement.bleServiceUuid)
        val engagementCbor = engagement.encodedDeviceEngagement
        val ident = Iso18013BleFramer.deriveBleIdent(engagement.walletSessionPublicKey.encoded)

        val nfcStatus = try {
            Iso18013NfcHandoverService.setActiveHandover(serviceUuid, engagementCbor)
            val adapter = runCatching { NfcAdapter.getDefaultAdapter(context) }.getOrNull()
            if (adapter != null && runCatching { adapter.isEnabled }.getOrDefault(false)) {
                RadioChannelStatus.ACTIVE
            } else {
                RadioChannelStatus.UNAVAILABLE
            }
        } catch (_: Throwable) {
            RadioChannelStatus.UNAVAILABLE
        }

        val bleStatus = if (!hasBlePermissions) {
            RadioChannelStatus.PERMISSION_REQUIRED
        } else {
            val listener = object : Iso18013BlePeripheralTransport.Listener {
                override fun onAdvertisingStarted() {
                    _state.update { it.copy(bleStatus = RadioChannelStatus.ACTIVE) }
                }

                override fun onSessionStarted(device: BluetoothDevice) {
                    _state.update { it.copy(bleStatus = RadioChannelStatus.ACTIVE) }
                }

                override fun onMessageReceived(device: BluetoothDevice, payload: ByteArray) {
                    onIncomingRequest?.invoke(payload)
                }

                override fun onSessionEnded(device: BluetoothDevice?) {
                    _state.update { it.copy(bleStatus = RadioChannelStatus.IDLE) }
                }

                override fun onTransportError(error: Throwable) {
                    _state.update { it.copy(bleStatus = RadioChannelStatus.UNAVAILABLE) }
                }
            }
            val transport = Iso18013BlePeripheralTransport(context, serviceUuid, ident, listener)
            try {
                synchronized(lock) { bleTransport = transport }
                transport.start()
                RadioChannelStatus.ACTIVE
            } catch (_: Throwable) {
                runCatching { transport.stop() }
                synchronized(lock) {
                    if (bleTransport === transport) bleTransport = null
                }
                RadioChannelStatus.UNAVAILABLE
            }
        }

        ident.fill(0)
        synchronized(lock) {
            activeEngagementBytes = engagementCbor
        }
        _state.update {
            it.copy(
                bleStatus = bleStatus,
                nfcStatus = nfcStatus,
            )
        }
    }

    fun startQrScan(
        hasCameraPermission: Boolean,
        onEngagement: (ParsedEngagementUri) -> Unit,
    ) {
        stopQrScan()
        if (!hasCameraPermission) {
            _state.update { it.copy(cameraStatus = RadioChannelStatus.PERMISSION_REQUIRED) }
            return
        }
        val scanner = CameraQrEngagementScanner(
            context = context,
            onEngagement = { parsed ->
                _state.update {
                    it.copy(
                        cameraStatus = RadioChannelStatus.IDLE,
                        scannedUri = parsed.rawUri,
                    )
                }
                onEngagement(parsed)
            },
            onError = {
                _state.update { it.copy(cameraStatus = RadioChannelStatus.UNAVAILABLE) }
            },
        )
        synchronized(lock) { qrScanner = scanner }
        _state.update { it.copy(cameraStatus = RadioChannelStatus.ACTIVE, scannedUri = null) }
        try {
            scanner.start()
        } catch (_: Throwable) {
            runCatching { scanner.stop() }
            synchronized(lock) {
                if (qrScanner === scanner) qrScanner = null
            }
            _state.update { it.copy(cameraStatus = RadioChannelStatus.UNAVAILABLE) }
        }
    }

    fun stopQrScan() {
        val currentScanner = synchronized(lock) {
            qrScanner.also { qrScanner = null }
        }
        runCatching { currentScanner?.stop() }
        _state.update { it.copy(cameraStatus = RadioChannelStatus.IDLE) }
    }

    fun stopPresentation() {
        val currentBle = synchronized(lock) {
            bleTransport.also { bleTransport = null }
        }
        runCatching {
            currentBle?.signalSessionEnd()
            currentBle?.stop()
        }
        runCatching { Iso18013NfcHandoverService.clearActiveHandover() }
        synchronized(lock) {
            activeEngagementBytes?.fill(0)
            activeEngagementBytes = null
        }
        _state.update {
            it.copy(
                bleStatus = RadioChannelStatus.IDLE,
                nfcStatus = RadioChannelStatus.IDLE,
            )
        }
    }

    fun stopAll() {
        stopPresentation()
        stopQrScan()
    }
}
