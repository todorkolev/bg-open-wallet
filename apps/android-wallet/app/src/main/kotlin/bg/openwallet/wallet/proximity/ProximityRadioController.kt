package bg.openwallet.wallet.proximity

import android.bluetooth.BluetoothDevice
import android.content.Context
import android.nfc.NfcAdapter
import android.view.Surface
import bg.openwallet.androidwallet.EstablishedMdocSession
import bg.openwallet.androidwallet.MdocRefusalReason
import bg.openwallet.androidwallet.MdocRequestRefused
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

/**
 * Holder-selected device engagement. QR forward engagement is the default; NFC static handover is
 * only armed when the holder explicitly selects it.
 */
enum class EngagementMode { QR, NFC }

data class ProximityRadioState(
    val bleStatus: RadioChannelStatus = RadioChannelStatus.IDLE,
    val nfcStatus: RadioChannelStatus = RadioChannelStatus.IDLE,
    val cameraStatus: RadioChannelStatus = RadioChannelStatus.IDLE,
    val scannedUri: String? = null,
    val requestReceived: Boolean = false,
    val engagementMode: EngagementMode = EngagementMode.QR,
    /** Set when an incoming request was refused (session terminated with status 20, no consent shown). */
    val refusalReason: MdocRefusalReason? = null,
)

internal interface ProximityUiHost {
    val radioState: StateFlow<ProximityRadioState>
    fun onStartHolderPresentation(engagement: WalletOwnedMdocEngagement)
    fun onApproveIncomingRequest(onComplete: (Boolean) -> Unit) {}
    fun onDenyIncomingRequest(onComplete: () -> Unit) {}
    fun onRefuseIncomingRequest(reason: MdocRefusalReason) {}
    fun onStopPresentation()
    fun onSelectEngagementMode(mode: EngagementMode) {}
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
    private var activeEngagementMode: EngagementMode = EngagementMode.QR
    private var pendingSession: PendingBlePresentationSession? = null

    /** Set once the holder's decision was sent; later reader frames are silently ignored. */
    private var presentationCompleted = false

    private val _state = MutableStateFlow(ProximityRadioState())
    val state: StateFlow<ProximityRadioState> = _state.asStateFlow()

    val hasPendingConsentRequest: Boolean
        get() = synchronized(lock) { pendingSession != null }

    /**
     * Starts holder engagement. [trustedReaderRoots] are the wallet's admitted reader trust anchors;
     * an empty list fails closed (every request is refused as `READER_TRUST_UNCONFIGURED`).
     * [requestGate] runs after ReaderAuth succeeds and before consent; it throws
     * [MdocRequestRefused] when the wallet cannot satisfy the request (for example an empty pool).
     */
    fun startPresentation(
        engagement: WalletOwnedMdocEngagement,
        hasBlePermissions: Boolean,
        trustedReaderRoots: List<X509Certificate>,
        engagementMode: EngagementMode = EngagementMode.QR,
        requestGate: ((ParsedMdocDeviceRequest) -> Unit)? = null,
        onRequestRefused: ((MdocRefusalReason) -> Unit)? = null,
        onIncomingRequestAwaitingConsent: ((ParsedMdocDeviceRequest) -> Unit)? = null,
    ) {
        stopPresentation()
        synchronized(lock) { presentationCompleted = false }
        require(!engagement.isConsumed) { "Cannot advertise a spent ISO 18013-5 engagement" }
        val serviceUuid = UUID.fromString(engagement.bleServiceUuid)
        val engagementCbor = engagement.encodedDeviceEngagement
        val eDeviceKey = engagement.eDeviceKeyBytes
        val ident = try {
            Iso18013BleFramer.deriveBleIdent(eDeviceKey)
        } finally {
            eDeviceKey.fill(0)
        }

        val nfcStatus = if (engagementMode != EngagementMode.NFC) {
            // QR forward engagement: NFC HCE static handover is never armed.
            runCatching { Iso18013NfcHandoverService.clearActiveHandover() }
            RadioChannelStatus.IDLE
        } else try {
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
                    if (shouldIgnoreIncomingFrame()) {
                        // A request already awaits the user's decision, or the exchange already completed:
                        // extra frames never replace, cancel or turn a finished exchange into a refusal.
                        payload.fill(0)
                        return
                    }
                    try {
                        receiveIncomingSessionEstablishment(
                            sessionEstablishmentCbor = payload,
                            device = device,
                            trustedReaderRoots = trustedReaderRoots,
                            sendOverTransport = { bytes ->
                                val transport = synchronized(lock) { bleTransport }
                                transport != null && transport.sendMessage(device, bytes)
                            },
                            requestGate = requestGate,
                            onAwaitingConsent = onIncomingRequestAwaitingConsent,
                        )
                    } catch (error: Throwable) {
                        val reason = (error as? MdocRequestRefused)?.reason ?: MdocRefusalReason.MALFORMED
                        stopPresentation()
                        _state.update { it.copy(bleStatus = RadioChannelStatus.IDLE, refusalReason = reason) }
                        onRequestRefused?.invoke(reason)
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
            activeEngagementMode = engagementMode
        }
        _state.update {
            it.copy(
                bleStatus = bleStatus,
                nfcStatus = nfcStatus,
                requestReceived = false,
                engagementMode = engagementMode,
                refusalReason = null,
            )
        }
    }

    /**
     * Decrypts and parses an incoming ISO/IEC 18013-5 `SessionEstablishment` into a pending
     * consent request WITHOUT consuming any credential or transmitting `SessionData`.
     *
     * Fail closed: if the request is malformed, ReaderAuth is absent or fails, the reader trust
     * list is empty, retention is requested, more than one document is requested, or the
     * [requestGate] refuses it, the holder sends ISO 18013-5 termination (`status = 20`), wipes the
     * session buffers, records the refusal reason, and NEVER creates a pending consent request.
     */
    internal fun receiveIncomingSessionEstablishment(
        sessionEstablishmentCbor: ByteArray,
        device: BluetoothDevice? = null,
        trustedReaderRoots: List<X509Certificate>,
        sendOverTransport: ((ByteArray) -> Boolean)? = null,
        requestGate: ((ParsedMdocDeviceRequest) -> Unit)? = null,
        onAwaitingConsent: ((ParsedMdocDeviceRequest) -> Unit)? = null,
    ): ParsedMdocDeviceRequest {
        val (engagement, mode) = synchronized(lock) {
            check(pendingSession == null) { "A proximity presentation request is already pending consent" }
            activeEngagement to activeEngagementMode
        }
        checkNotNull(engagement) { "No active holder engagement" }

        var opened: bg.openwallet.androidwallet.IncomingMdocSessionRequest? = null
        val parsed = try {
            val handoverCbor = if (mode == EngagementMode.NFC) {
                Iso18013NfcHandoverService.activeHandoverSelectIfRead()?.let { hs ->
                    try {
                        WalletOwnedMdocEngagement.nfcStaticHandover(hs)
                    } finally {
                        hs.fill(0)
                    }
                }
            } else {
                null
            }
            val session = try {
                engagement.openIncomingSessionEstablishment(
                    sessionEstablishmentCbor = sessionEstablishmentCbor,
                    handoverCbor = handoverCbor,
                )
            } catch (error: Throwable) {
                throw MdocRequestRefused(MdocRefusalReason.MALFORMED, "SessionEstablishment rejected: ${error.message}")
            } finally {
                handoverCbor?.fill(0)
            }
            opened = session
            val decryptedRequest = session.deviceRequest
            val request = try {
                MdocDeviceRequestParser.parse(
                    deviceRequestCbor = decryptedRequest,
                    sessionTranscript = session.session.sessionTranscript,
                    trustedReaderRoots = trustedReaderRoots,
                )
            } finally {
                decryptedRequest.fill(0)
            }
            requestGate?.invoke(request)
            request
        } catch (error: Throwable) {
            refuse(opened, sendOverTransport)
            val refusal = error as? MdocRequestRefused
                ?: MdocRequestRefused(MdocRefusalReason.MALFORMED, error.message ?: "request rejected")
            _state.update { it.copy(requestReceived = false, refusalReason = refusal.reason) }
            throw refusal
        }
        val session = checkNotNull(opened)

        // Engagement is now spent; retain only the live ECDH session awaiting explicit user Allow/Deny.
        synchronized(lock) {
            activeEngagement = null
            activeEngagementBytes?.fill(0)
            activeEngagementBytes = null
            pendingSession = PendingBlePresentationSession(
                device = device,
                session = session.session,
                request = parsed,
                sendOverTransport = sendOverTransport,
            )
        }
        runCatching { Iso18013NfcHandoverService.clearActiveHandover() }
        _state.update { it.copy(requestReceived = true, nfcStatus = RadioChannelStatus.IDLE, refusalReason = null) }
        onAwaitingConsent?.invoke(parsed)
        return parsed
    }

    /** Sends ISO 18013-5 termination (`status = 20`), wipes buffers and spends the engagement. */
    private fun refuse(
        opened: bg.openwallet.androidwallet.IncomingMdocSessionRequest?,
        sendOverTransport: ((ByteArray) -> Boolean)?,
    ) {
        val termination = EstablishedMdocSession.encodeSessionTermination()
        try {
            runCatching { sendOverTransport?.invoke(termination) }
        } finally {
            termination.fill(0)
            runCatching { opened?.close() }
            synchronized(lock) {
                activeEngagement = null
                activeEngagementBytes?.fill(0)
                activeEngagementBytes = null
            }
            runCatching { Iso18013NfcHandoverService.clearActiveHandover() }
        }
    }

    /** Refuses the pending request after consent (for example no screen lock): status 20, no credential use. */
    fun refusePendingPresentation(reason: MdocRefusalReason): Boolean {
        val pending = synchronized(lock) { pendingSession.also { pendingSession = null } } ?: return false
        val termination = EstablishedMdocSession.encodeSessionTermination()
        try {
            runCatching { pending.sendOverTransport?.invoke(termination) }
        } finally {
            termination.fill(0)
            runCatching { pending.session.close() }
        }
        _state.update { it.copy(requestReceived = false, refusalReason = reason) }
        return true
    }

    /**
     * Completes a pending incoming proximity presentation AFTER explicit user Allow: builds the
     * signed `DeviceResponse`, encrypts terminal `SessionData` (`status = 20`), transmits it over
     * BLE, and tears down the session.
     */
    fun approvePendingPresentation(
        buildDeviceResponse: (sessionTranscript: ByteArray, request: ParsedMdocDeviceRequest) -> ByteArray,
    ): Boolean {
        val pending = synchronized(lock) {
            pendingSession.also {
                pendingSession = null
                // The session is consumed by this decision whatever its outcome.
                if (it != null) presentationCompleted = true
            }
        } ?: return false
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
        } catch (error: Throwable) {
            val termination = EstablishedMdocSession.encodeSessionTermination()
            try {
                runCatching { pending.sendOverTransport?.invoke(termination) }
            } finally {
                termination.fill(0)
            }
            val reason = (error as? MdocRequestRefused)?.reason ?: MdocRefusalReason.SIGNING_FAILED
            _state.update { it.copy(bleStatus = RadioChannelStatus.UNAVAILABLE, refusalReason = reason) }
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
     * Convenience helper for direct synchronous `SessionEstablishment` handling in tests. The
     * request is subjected to the same strict ReaderAuth/retention policy as the consent path.
     */
    fun handleIncomingSessionEstablishment(
        sessionEstablishmentCbor: ByteArray,
        trustedReaderRoots: List<X509Certificate>,
        buildDeviceResponse: (sessionTranscript: ByteArray, request: ParsedMdocDeviceRequest) -> ByteArray,
    ): ByteArray {
        val (engagement, mode) = synchronized(lock) { activeEngagement to activeEngagementMode }
        checkNotNull(engagement) { "No active holder engagement" }
        val handoverCbor = if (mode == EngagementMode.NFC) {
            Iso18013NfcHandoverService.activeHandoverSelectIfRead()?.let { hs ->
                try {
                    WalletOwnedMdocEngagement.nfcStaticHandover(hs)
                } finally {
                    hs.fill(0)
                }
            }
        } else {
            null
        }
        val opened = try {
            engagement.openIncomingSessionEstablishment(sessionEstablishmentCbor, handoverCbor)
        } finally {
            handoverCbor?.fill(0)
        }
        return opened.use { incoming ->
            val transcript = incoming.session.sessionTranscript.copyOf()
            try {
                val request = MdocDeviceRequestParser.parse(incoming.deviceRequest, transcript, trustedReaderRoots)
                val response = buildDeviceResponse(transcript, request)
                try {
                    incoming.session.encryptDeviceResponse(response).encoded
                } finally {
                    response.fill(0)
                }
            } finally {
                transcript.fill(0)
            }
        }
    }

    /** True while a verified request awaits consent; further BLE frames are dropped, not processed. */
    internal fun shouldIgnoreIncomingFrame(): Boolean = synchronized(lock) { pendingSession != null || presentationCompleted }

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

    fun clearRefusal() {
        _state.update { it.copy(refusalReason = null) }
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
