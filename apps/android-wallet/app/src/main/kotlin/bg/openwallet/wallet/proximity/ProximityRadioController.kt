package bg.openwallet.wallet.proximity

import android.bluetooth.BluetoothDevice
import android.content.Context
import android.nfc.NfcAdapter
import android.view.Surface
import bg.openwallet.androidwallet.EstablishedMdocSession
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import java.security.cert.X509Certificate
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
    val requestReceived: Boolean = false,
)

internal interface ProximityUiHost {
    val radioState: StateFlow<ProximityRadioState>
    fun onStartHolderPresentation(engagement: WalletOwnedMdocEngagement)
    fun onApproveIncomingRequest(onComplete: (Boolean) -> Unit) {}
    fun onDenyIncomingRequest(onComplete: () -> Unit) {}
    fun onStopPresentation()
    fun onTriggerQrScan(previewSurface: Surface? = null, onScanned: (ParsedEngagementUri) -> Unit)
    fun onStopQrScan()

    companion object {
        val NoOp: ProximityUiHost = object : ProximityUiHost {
            override val radioState: StateFlow<ProximityRadioState> = MutableStateFlow(ProximityRadioState())
            override fun onStartHolderPresentation(engagement: WalletOwnedMdocEngagement) {}
            override fun onStopPresentation() {}
            override fun onTriggerQrScan(previewSurface: Surface?, onScanned: (ParsedEngagementUri) -> Unit) {}
            override fun onStopQrScan() {}
        }
    }
}

/**
 * Activity-owned controller coordinating ISO/IEC 18013-5 BLE GATT peripheral advertising,
 * NFC HCE Type 4 Tag handover binding, and Camera2 QR engagement scanning.
 *
 * Incoming BLE `SessionEstablishment` payloads are decrypted and parsed for explicit user consent;
 * credentials are NEVER consumed or transmitted automatically before the holder taps Allow.
 */
class ProximityRadioController(
    private val context: Context,
) {
    private data class PendingBlePresentationSession(
        val device: BluetoothDevice?,
        val session: EstablishedMdocSession,
        val request: ParsedMdocDeviceRequest,
        val sendOverTransport: ((ByteArray) -> Boolean)?,
    )

    private val lock = Any()
    private var bleTransport: Iso18013BlePeripheralTransport? = null
    private var qrScanner: CameraQrEngagementScanner? = null
    private var activeEngagement: WalletOwnedMdocEngagement? = null
    private var activeEngagementBytes: ByteArray? = null
    private var pendingSession: PendingBlePresentationSession? = null

    private val _state = MutableStateFlow(ProximityRadioState())
    val state: StateFlow<ProximityRadioState> = _state.asStateFlow()

    val hasPendingConsentRequest: Boolean
        get() = synchronized(lock) { pendingSession != null }

    fun startPresentation(
        engagement: WalletOwnedMdocEngagement,
        hasBlePermissions: Boolean,
        trustedReaderRoots: List<X509Certificate> = emptyList(),
        onIncomingRequestAwaitingConsent: ((ParsedMdocDeviceRequest) -> Unit)? = null,
    ) {
        stopPresentation()
        require(!engagement.isConsumed) { "Cannot advertise a spent ISO 18013-5 engagement" }
        val serviceUuid = UUID.fromString(engagement.bleServiceUuid)
        val engagementCbor = engagement.encodedDeviceEngagement
        val eDeviceKey = engagement.eDeviceKeyBytes
        val ident = try {
            Iso18013BleFramer.deriveBleIdent(eDeviceKey)
        } finally {
            eDeviceKey.fill(0)
        }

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
                    try {
                        receiveIncomingSessionEstablishment(
                            sessionEstablishmentCbor = payload,
                            device = device,
                            trustedReaderRoots = trustedReaderRoots,
                            sendOverTransport = { bytes ->
                                val transport = synchronized(lock) { bleTransport }
                                transport != null && transport.sendMessage(device, bytes)
                            },
                            onAwaitingConsent = onIncomingRequestAwaitingConsent,
                        )
                    } catch (_: Throwable) {
                        stopPresentation()
                        _state.update { it.copy(bleStatus = RadioChannelStatus.UNAVAILABLE) }
                    } finally {
                        payload.fill(0)
                    }
                }

                override fun onSessionEnded(device: BluetoothDevice?) {
                    closePendingSession()
                    _state.update { it.copy(bleStatus = RadioChannelStatus.IDLE, requestReceived = false) }
                }

                override fun onTransportError(error: Throwable) {
                    closePendingSession()
                    _state.update { it.copy(bleStatus = RadioChannelStatus.UNAVAILABLE, requestReceived = false) }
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
            activeEngagement = engagement
            activeEngagementBytes = engagementCbor
        }
        _state.update {
            it.copy(
                bleStatus = bleStatus,
                nfcStatus = nfcStatus,
                requestReceived = false,
            )
        }
    }

    /**
     * Decrypts and parses an incoming ISO/IEC 18013-5 `SessionEstablishment` into a pending
     * consent request WITHOUT consuming any credential or transmitting `SessionData`.
     */
    internal fun receiveIncomingSessionEstablishment(
        sessionEstablishmentCbor: ByteArray,
        device: BluetoothDevice? = null,
        trustedReaderRoots: List<X509Certificate> = emptyList(),
        sendOverTransport: ((ByteArray) -> Boolean)? = null,
        onAwaitingConsent: ((ParsedMdocDeviceRequest) -> Unit)? = null,
    ): ParsedMdocDeviceRequest {
        val engagement = synchronized(lock) {
            check(pendingSession == null) { "A proximity presentation request is already pending consent" }
            activeEngagement
        } ?: throw IllegalStateException("No active holder engagement")

        val nfcHandoverSelect = Iso18013NfcHandoverService.activeHandoverSelectIfRead()
        val handoverCbor = nfcHandoverSelect?.let { hs ->
            try {
                WalletOwnedMdocEngagement.nfcStaticHandover(hs)
            } finally {
                hs.fill(0)
            }
        }
        val opened = try {
            engagement.openIncomingSessionEstablishment(
                sessionEstablishmentCbor = sessionEstablishmentCbor,
                handoverCbor = handoverCbor,
            )
        } finally {
            handoverCbor?.fill(0)
        }

        val parsed = try {
            val decryptedRequest = opened.deviceRequest
            try {
                MdocDeviceRequestParser.parse(
                    deviceRequestCbor = decryptedRequest,
                    sessionTranscript = opened.session.sessionTranscript,
                    trustedReaderRoots = trustedReaderRoots,
                )
            } finally {
                decryptedRequest.fill(0)
            }
        } catch (error: Throwable) {
            opened.close()
            throw error
        }

        // Engagement is now spent; retain only the live ECDH session awaiting explicit user Allow/Deny.
        synchronized(lock) {
            activeEngagement = null
            activeEngagementBytes?.fill(0)
            activeEngagementBytes = null
            pendingSession = PendingBlePresentationSession(
                device = device,
                session = opened.session,
                request = parsed,
                sendOverTransport = sendOverTransport,
            )
        }
        runCatching { Iso18013NfcHandoverService.clearActiveHandover() }
        _state.update { it.copy(requestReceived = true, nfcStatus = RadioChannelStatus.IDLE) }
        onAwaitingConsent?.invoke(parsed)
        return parsed
    }

    /**
     * Completes a pending incoming proximity presentation AFTER explicit user Allow: builds the
     * signed `DeviceResponse`, encrypts terminal `SessionData` (`status = 20`), transmits it over
     * BLE, and tears down the session.
     */
    fun approvePendingPresentation(
        buildDeviceResponse: (sessionTranscript: ByteArray, request: ParsedMdocDeviceRequest) -> ByteArray,
    ): Boolean {
        val pending = synchronized(lock) { pendingSession.also { pendingSession = null } } ?: return false
        var responsePlaintext: ByteArray? = null
        var encryptedEncoded: ByteArray? = null
        var encryptedCiphertext: ByteArray? = null
        val transcriptCopy = pending.session.sessionTranscript.copyOf()
        return try {
            responsePlaintext = buildDeviceResponse(transcriptCopy, pending.request)
            val sessionData = pending.session.encryptDeviceResponse(responsePlaintext)
            encryptedEncoded = sessionData.encoded
            encryptedCiphertext = sessionData.ciphertextAndTag
            val sent = pending.sendOverTransport?.invoke(encryptedEncoded) ?: false
            if (!sent) {
                _state.update { it.copy(bleStatus = RadioChannelStatus.UNAVAILABLE) }
            }
            sent
        } catch (_: Throwable) {
            val termination = EstablishedMdocSession.encodeSessionTermination()
            try {
                runCatching { pending.sendOverTransport?.invoke(termination) }
            } finally {
                termination.fill(0)
            }
            _state.update { it.copy(bleStatus = RadioChannelStatus.UNAVAILABLE) }
            false
        } finally {
            transcriptCopy.fill(0)
            responsePlaintext?.fill(0)
            encryptedEncoded?.fill(0)
            encryptedCiphertext?.fill(0)
            runCatching { pending.session.close() }
            runCatching { Iso18013NfcHandoverService.clearActiveHandover() }
            _state.update { it.copy(requestReceived = false, nfcStatus = RadioChannelStatus.IDLE) }
        }
    }

    /**
     * Denies a pending incoming proximity presentation WITHOUT touching credentials: sends ISO
     * 18013-5 termination (`status = 20`) / `STATE_END`, closes the session, and stops BLE & NFC.
     */
    fun denyPendingPresentation(): Boolean {
        val pending = synchronized(lock) { pendingSession.also { pendingSession = null } }
        if (pending != null) {
            val termination = EstablishedMdocSession.encodeSessionTermination()
            try {
                runCatching { pending.sendOverTransport?.invoke(termination) }
            } finally {
                termination.fill(0)
                runCatching { pending.session.close() }
            }
        }
        stopPresentation()
        return pending != null
    }

    /**
     * Convenience helper for direct synchronous `SessionEstablishment` handling in tests.
     */
    fun handleIncomingSessionEstablishment(
        sessionEstablishmentCbor: ByteArray,
        buildDeviceResponse: (deviceRequest: ByteArray) -> ByteArray,
    ): ByteArray {
        val engagement = synchronized(lock) { activeEngagement }
            ?: throw IllegalStateException("No active holder engagement")
        val nfcHandoverSelect = Iso18013NfcHandoverService.activeHandoverSelectIfRead()
        val handoverCbor = nfcHandoverSelect?.let { hs ->
            try {
                WalletOwnedMdocEngagement.nfcStaticHandover(hs)
            } finally {
                hs.fill(0)
            }
        }
        return try {
            engagement.handleIncomingSessionEstablishment(
                sessionEstablishmentCbor = sessionEstablishmentCbor,
                handoverCbor = handoverCbor,
                buildDeviceResponse = buildDeviceResponse,
            )
        } finally {
            handoverCbor?.fill(0)
        }
    }

    fun pauseNfcHandover() {
        runCatching { Iso18013NfcHandoverService.clearActiveHandover() }
        _state.update { it.copy(nfcStatus = RadioChannelStatus.IDLE) }
    }

    fun startQrScan(
        hasCameraPermission: Boolean,
        previewSurface: Surface? = null,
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
            scanner.start(previewSurface)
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
        closePendingSession()
        val currentBle = synchronized(lock) {
            bleTransport.also { bleTransport = null }
        }
        runCatching {
            currentBle?.signalSessionEnd()
            currentBle?.stop()
        }
        runCatching { Iso18013NfcHandoverService.clearActiveHandover() }
        synchronized(lock) {
            activeEngagement = null
            activeEngagementBytes?.fill(0)
            activeEngagementBytes = null
        }
        _state.update {
            it.copy(
                bleStatus = RadioChannelStatus.IDLE,
                nfcStatus = RadioChannelStatus.IDLE,
                requestReceived = false,
            )
        }
    }

    fun stopAll() {
        stopPresentation()
        stopQrScan()
    }

    private fun closePendingSession() {
        val pending = synchronized(lock) { pendingSession.also { pendingSession = null } }
        runCatching { pending?.session?.close() }
    }
}
