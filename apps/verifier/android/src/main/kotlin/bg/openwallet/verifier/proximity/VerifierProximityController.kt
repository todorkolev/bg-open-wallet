package bg.openwallet.verifier.proximity

import android.app.Activity
import android.content.Context
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class VerifierRadioStatus {
    IDLE,
    SCANNING,
    CONNECTED,
    UNAVAILABLE,
    PERMISSION_REQUIRED,
}

data class VerifierRadioState(
    val scanningActive: Boolean = false,
    val nfcStatus: VerifierRadioStatus = VerifierRadioStatus.IDLE,
    val bleStatus: VerifierRadioStatus = VerifierRadioStatus.IDLE,
    val handoverDetected: Boolean = false,
)

/**
 * Activity-owned controller wiring ISO/IEC 18013-5 NFC Reader Mode and BLE GATT Central
 * transport into the verifier lifecycle without retaining session bytes on disk.
 */
class VerifierProximityController(
    private val context: Context,
    private val onResponsePayload: (ByteArray) -> Unit = {},
) {
    private val lock = Any()
    private var bleTransport: Iso18013BleCentralTransport? = null
    private var blePermissionsGranted = false

    private val _state = MutableStateFlow(VerifierRadioState())
    val state: StateFlow<VerifierRadioState> = _state.asStateFlow()

    val isScanningActive: Boolean
        get() = _state.value.scanningActive

    private val nfcReader = Iso18013NfcReader(
        onHandoverSelect = { handover ->
            handleHandoverSelect(handover)
        },
        onError = {
            _state.update { it.copy(nfcStatus = VerifierRadioStatus.UNAVAILABLE) }
        },
    )

    fun startScanning(activity: Activity, hasBlePermissions: Boolean) {
        synchronized(lock) { blePermissionsGranted = hasBlePermissions }
        val nfcEnabled = runCatching { nfcReader.enable(activity) }.getOrDefault(false)
        val nfcStatus = if (nfcEnabled) VerifierRadioStatus.SCANNING else VerifierRadioStatus.UNAVAILABLE
        val bleStatus = if (hasBlePermissions) {
            VerifierRadioStatus.SCANNING
        } else {
            VerifierRadioStatus.PERMISSION_REQUIRED
        }
        _state.update {
            it.copy(
                scanningActive = true,
                nfcStatus = nfcStatus,
                bleStatus = bleStatus,
                handoverDetected = false,
            )
        }
    }

    fun updateBlePermissions(hasBlePermissions: Boolean) {
        synchronized(lock) { blePermissionsGranted = hasBlePermissions }
        _state.update { current ->
            if (!current.scanningActive) {
                current
            } else {
                current.copy(
                    bleStatus = if (hasBlePermissions) {
                        if (current.bleStatus == VerifierRadioStatus.PERMISSION_REQUIRED) {
                            VerifierRadioStatus.SCANNING
                        } else {
                            current.bleStatus
                        }
                    } else {
                        VerifierRadioStatus.PERMISSION_REQUIRED
                    },
                )
            }
        }
    }

    fun onActivityResume(activity: Activity) {
        if (!_state.value.scanningActive) return
        val nfcEnabled = runCatching { nfcReader.enable(activity) }.getOrDefault(false)
        _state.update {
            it.copy(nfcStatus = if (nfcEnabled) VerifierRadioStatus.SCANNING else VerifierRadioStatus.UNAVAILABLE)
        }
    }

    fun onActivityPause(activity: Activity) {
        runCatching { nfcReader.disable(activity) }
        if (_state.value.scanningActive) {
            _state.update { it.copy(nfcStatus = VerifierRadioStatus.IDLE) }
        }
    }

    fun connectBleCentral(serviceUuid: UUID, expectedIdent: ByteArray): Boolean {
        val hasPermissions = synchronized(lock) { blePermissionsGranted }
        if (!hasPermissions) {
            _state.update { it.copy(bleStatus = VerifierRadioStatus.PERMISSION_REQUIRED) }
            return false
        }
        closeBleTransport()
        val listener = object : Iso18013BleCentralTransport.Listener {
            override fun onConnected() {
                _state.update { it.copy(bleStatus = VerifierRadioStatus.CONNECTED) }
            }

            override fun onResponseReceived(payload: ByteArray) {
                try {
                    onResponsePayload(payload)
                } finally {
                    payload.fill(0)
                }
            }

            override fun onDisconnected() {
                _state.update { current ->
                    current.copy(
                        bleStatus = if (current.scanningActive) VerifierRadioStatus.SCANNING else VerifierRadioStatus.IDLE,
                    )
                }
            }

            override fun onError(error: Throwable) {
                _state.update { it.copy(bleStatus = VerifierRadioStatus.UNAVAILABLE) }
            }
        }
        val transport = Iso18013BleCentralTransport(context, serviceUuid, expectedIdent, listener)
        synchronized(lock) { bleTransport = transport }
        return try {
            transport.startScan()
            _state.update { it.copy(bleStatus = VerifierRadioStatus.SCANNING) }
            true
        } catch (_: Throwable) {
            runCatching { transport.close() }
            synchronized(lock) {
                if (bleTransport === transport) bleTransport = null
            }
            _state.update { it.copy(bleStatus = VerifierRadioStatus.UNAVAILABLE) }
            false
        }
    }

    fun stopScanning(activity: Activity?) {
        if (activity != null) {
            runCatching { nfcReader.disable(activity) }
        }
        closeBleTransport()
        _state.value = VerifierRadioState()
    }

    internal fun handleHandoverSelect(handover: Iso18013HandoverSelect) {
        val expectedIdent = Iso18013BleCentralFramer.deriveExpectedBleIdent(handover.deviceEngagementCbor)
        try {
            _state.update { it.copy(handoverDetected = true) }
            connectBleCentral(handover.bleServiceUuid, expectedIdent)
        } finally {
            expectedIdent.fill(0)
            handover.deviceEngagementCbor.fill(0)
            handover.rawNdefMessage.fill(0)
        }
    }

    private fun closeBleTransport() {
        val current = synchronized(lock) {
            bleTransport.also { bleTransport = null }
        }
        runCatching { current?.close() }
    }
}
