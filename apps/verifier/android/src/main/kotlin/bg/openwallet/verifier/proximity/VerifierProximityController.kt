package bg.openwallet.verifier.proximity

import android.app.Activity
import android.content.Context
import android.view.Surface
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.EstablishedMdocSession
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.UUID
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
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
    val cameraStatus: VerifierRadioStatus = VerifierRadioStatus.IDLE,
    val handoverDetected: Boolean = false,
    /** Set when the verifier refused to proceed (for example no provisioned reader key/certificate). */
    val refusal: RefusalCode? = null,
)

/** Thrown when the holder's terminal `SessionData` is not a valid status-20 response. */
internal open class HolderSessionRefused(message: String) : IllegalStateException(message)

/** The holder ended the session with status 20 and no DeviceResponse: an explicit holder refusal. */
internal class HolderDeclined : HolderSessionRefused("Holder terminated the session without a DeviceResponse")

/**
 * Ephemeral ISO/IEC 18013-5 verifier session key state for building `SessionEstablishment` and
 * decrypting the holder's terminal `SessionData` response over BLE GATT.
 */
internal class VerifierEphemeralMdocSession private constructor(
    private val skReader: ByteArray,
    private val skDevice: ByteArray,
    private val readerPublicKey: PublicKey,
    private var eReaderPrivateKey: PrivateKey?,
    private val sessionTranscript: ByteArray,
) : AutoCloseable {
    fun sessionTranscriptCopy(): ByteArray = sessionTranscript.copyOf()

    fun takeReaderPrivateKey(): PrivateKey? = eReaderPrivateKey.also { eReaderPrivateKey = null }

    internal fun readerPrivateKeyOrNull(): PrivateKey? = eReaderPrivateKey

    /**
     * Encrypts a reader-signed `DeviceRequest` into `SessionEstablishment`. Unsigned requests are
     * refused: the request must carry exactly one DocRequest with `readerAuth`.
     */
    fun buildSessionEstablishment(deviceRequestCbor: ByteArray): ByteArray {
        val inspected = MdocDeviceRequestVerifier.inspect(deviceRequestCbor, sessionTranscript, trustedReaderRoots = emptyList())
        check(inspected.readerAuthPresent) { "Refusing to send an unsigned DeviceRequest" }
        check(!inspected.anyIntentToRetain) { "Refusing to request retention" }
        val ciphertext = crypt(Cipher.ENCRYPT_MODE, skReader, direction = 0, deviceRequestCbor)
        return try {
            WalletOwnedMdocEngagement.encodeSessionEstablishment(readerPublicKey, ciphertext)
        } finally {
            ciphertext.fill(0)
        }
    }

    /** Decrypts the holder's terminal `SessionData`, which must carry `data` and `status = 20`. */
    fun decryptDeviceSessionData(sessionDataCbor: ByteArray): ByteArray {
        val ciphertext = extractSessionDataField(sessionDataCbor)
        return try {
            crypt(Cipher.DECRYPT_MODE, skDevice, direction = 1, ciphertext)
        } finally {
            ciphertext.fill(0)
        }
    }

    override fun close() {
        skReader.fill(0)
        skDevice.fill(0)
        sessionTranscript.fill(0)
        val key = eReaderPrivateKey
        eReaderPrivateKey = null
        if (key != null) {
            runCatching { key.destroy() }
        }
    }

    companion object {
        fun establish(
            deviceEngagementCbor: ByteArray,
            eDeviceKeyBytes: ByteArray,
            handoverCbor: ByteArray? = null,
        ): VerifierEphemeralMdocSession {
            val walletPublicKey = decodeTag24CoseP256Key(eDeviceKeyBytes)
            val readerKeyPair: KeyPair = KeyPairGenerator.getInstance("EC").run {
                initialize(ECGenParameterSpec("secp256r1"))
                generateKeyPair()
            }
            val readerKeyTag24 = tag24(CborEncoding.bytes(encodeCoseP256Key(readerKeyPair.public as ECPublicKey)))
            val handover = handoverCbor ?: CborEncoding.nullValue()
            val transcript = CborEncoding.array(
                tag24(CborEncoding.bytes(deviceEngagementCbor)),
                readerKeyTag24,
                handover,
            )
            val secret = KeyAgreement.getInstance("ECDH").run {
                init(readerKeyPair.private)
                doPhase(walletPublicKey, true)
                generateSecret()
            }
            return try {
                val salt = MessageDigest.getInstance("SHA-256").digest(tag24(CborEncoding.bytes(transcript)))
                val prk = hmacSha256(salt, secret)
                try {
                    val skReader = hmacSha256(prk, "SKReader\u0001".toByteArray(Charsets.US_ASCII))
                    val skDevice = hmacSha256(prk, "SKDevice\u0001".toByteArray(Charsets.US_ASCII))
                    VerifierEphemeralMdocSession(
                        skReader = skReader,
                        skDevice = skDevice,
                        readerPublicKey = readerKeyPair.public,
                        eReaderPrivateKey = readerKeyPair.private,
                        sessionTranscript = transcript.copyOf(),
                    )
                } finally {
                    prk.fill(0)
                    salt.fill(0)
                }
            } finally {
                secret.fill(0)
                transcript.fill(0)
            }
        }

        private fun crypt(mode: Int, key: ByteArray, direction: Int, input: ByteArray): ByteArray {
            val nonce = ByteBuffer.allocate(12)
                .putInt(0)
                .putInt(direction)
                .putInt(EstablishedMdocSession.COUNTERS_START_AT)
                .array()
            return Cipher.getInstance("AES/GCM/NoPadding").run {
                init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(EstablishedMdocSession.AUTHENTICATION_TAG_BITS, nonce))
                doFinal(input)
            }
        }

        private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }

        private fun tag24(value: ByteArray): ByteArray = byteArrayOf(0xD8.toByte(), 0x18) + value

        private fun encodeCoseP256Key(key: ECPublicKey): ByteArray {
            fun fixed32(value: BigInteger): ByteArray {
                val raw = value.toByteArray()
                val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, 33) else raw
                require(unsigned.size <= 32) { "P-256 coordinate exceeds 32 bytes" }
                return ByteArray(32 - unsigned.size) + unsigned
            }
            return CborEncoding.map(
                CborEncoding.integer(1L) to CborEncoding.integer(2L),
                CborEncoding.integer(-1L) to CborEncoding.integer(1L),
                CborEncoding.integer(-2L) to CborEncoding.bytes(fixed32(key.w.affineX)),
                CborEncoding.integer(-3L) to CborEncoding.bytes(fixed32(key.w.affineY)),
            )
        }

        private fun decodeTag24CoseP256Key(tag24Bytes: ByteArray): PublicKey {
            require(tag24Bytes.size >= 4 && tag24Bytes[0] == 0xD8.toByte() && tag24Bytes[1] == 0x18.toByte()) {
                "Expected CBOR Tag 24 EDeviceKeyBytes"
            }
            val outer = SimpleCborReader(tag24Bytes, 2)
            val coseBytes = outer.readBytes()
            outer.requireEnd()
            val inner = SimpleCborReader(coseBytes, 0)
            val entries = inner.readHead(5)
            var kty: Int? = null
            var crv: Int? = null
            var x: ByteArray? = null
            var y: ByteArray? = null
            repeat(entries) {
                when (inner.readInt()) {
                    1 -> kty = inner.readInt()
                    -1 -> crv = inner.readInt()
                    -2 -> x = inner.readBytes()
                    -3 -> y = inner.readBytes()
                    else -> inner.skipItem(0)
                }
            }
            inner.requireEnd()
            require(kty == 2 && crv == 1) { "EDeviceKey must be EC2 P-256" }
            val xb = requireNotNull(x)
            val yb = requireNotNull(y)
            require(xb.size == 32 && yb.size == 32) { "EDeviceKey P-256 coordinates must be 32 bytes" }
            val params = AlgorithmParameters.getInstance("EC").run {
                init(ECGenParameterSpec("secp256r1"))
                getParameterSpec(ECParameterSpec::class.java)
            }
            return KeyFactory.getInstance("EC").generatePublic(
                ECPublicKeySpec(ECPoint(BigInteger(1, xb), BigInteger(1, yb)), params),
            )
        }

        private fun extractSessionDataField(sessionDataCbor: ByteArray): ByteArray {
            val reader = SimpleCborReader(sessionDataCbor, 0)
            val count = reader.readHead(5)
            require(count in 1..2) { "SessionData must have 1..2 entries" }
            var data: ByteArray? = null
            var status: Int? = null
            repeat(count) {
                when (val key = reader.readText()) {
                    "data" -> {
                        require(data == null) { "Duplicate SessionData data" }
                        data = reader.readBytes()
                    }
                    "status" -> {
                        require(status == null) { "Duplicate SessionData status" }
                        status = reader.readInt()
                    }
                    else -> throw IllegalArgumentException("Unexpected SessionData key: $key")
                }
            }
            reader.requireEnd()
            if (status != EstablishedMdocSession.FINAL_SESSION_STATUS) {
                data?.fill(0)
                throw HolderSessionRefused("Holder SessionData status is not 20 (got $status)")
            }
            return data ?: throw HolderDeclined()
        }

        private class SimpleCborReader(private val src: ByteArray, start: Int) {
            private var pos = start

            private fun peek(): Int {
                require(pos < src.size) { "Truncated CBOR" }
                return src[pos].toInt() and 0xFF
            }

            private fun next(): Int = peek().also { pos++ }

            fun readHead(major: Int): Int {
                val h = next()
                require(h ushr 5 == major) { "Unexpected CBOR major type" }
                return readLen(h and 0x1F)
            }

            private fun readLen(ai: Int): Int = when (ai) {
                in 0..23 -> ai
                24 -> next()
                25 -> (next() shl 8) or next()
                26 -> {
                    val v = ((next().toLong() and 0xFFL) shl 24) or
                        ((next().toLong() and 0xFFL) shl 16) or
                        ((next().toLong() and 0xFFL) shl 8) or
                        (next().toLong() and 0xFFL)
                    require(v in 0L..Iso18013BleCentralFramer.MAX_MESSAGE_BYTES.toLong())
                    v.toInt()
                }
                else -> throw IllegalArgumentException("Unsupported CBOR additional info: $ai")
            }

            fun readInt(): Int = if (peek() ushr 5 == 0) readHead(0) else -1 - readHead(1)

            fun readBytes(): ByteArray {
                val len = readHead(2)
                require(len in 0..(src.size - pos)) { "Truncated CBOR bstr" }
                return src.copyOfRange(pos, pos + len).also { pos += len }
            }

            fun readText(): String {
                val len = readHead(3)
                require(len in 0..(src.size - pos)) { "Truncated CBOR tstr" }
                return src.copyOfRange(pos, pos + len).toString(Charsets.UTF_8).also { pos += len }
            }

            fun skipItem(depth: Int) {
                require(depth <= 12)
                val h = next()
                val major = h ushr 5
                val ai = h and 0x1F
                when (major) {
                    0, 1 -> readLen(ai)
                    2, 3 -> {
                        val len = readLen(ai)
                        require(len in 0..(src.size - pos))
                        pos += len
                    }
                    4 -> repeat(readLen(ai)) { skipItem(depth + 1) }
                    5 -> repeat(readLen(ai)) { skipItem(depth + 1); skipItem(depth + 1) }
                    6 -> { readLen(ai); skipItem(depth + 1) }
                    7 -> when (ai) {
                        in 0..23 -> Unit
                        24 -> next()
                        25 -> repeat(2) { next() }
                        26 -> repeat(4) { next() }
                        27 -> repeat(8) { next() }
                        else -> throw IllegalArgumentException("Unsupported CBOR simple value")
                    }
                }
            }

            fun requireEnd() = require(pos == src.size) { "Trailing CBOR bytes" }
        }
    }
}

/**
 * Activity-owned controller wiring ISO/IEC 18013-5 NFC Reader Mode, Camera2 QR engagement scanning,
 * and BLE GATT Central transport into the verifier lifecycle without retaining session bytes on disk.
 */
class VerifierProximityController(
    private val context: Context,
    /**
     * Produces the reader-signed `DeviceRequest` for a SessionTranscript (see [ReaderRequestSigner]).
     * `null` means no reader key/certificate is provisioned: the controller fails closed.
     */
    private val readerRequestSigner: ((sessionTranscript: ByteArray) -> ByteArray)? = null,
    private val sessionDeadlineMillis: Long = 30_000,
    private val onResponsePayload: (
        responsePayload: ByteArray,
        sessionTranscript: ByteArray,
        eReaderPrivateKey: PrivateKey?,
    ) -> Unit = { _, _, _ -> },
) {
    private val lock = Any()
    private var bleTransport: Iso18013BleCentralTransport? = null
    private var qrScanner: CameraQrEngagementScanner? = null
    private var activeSession: VerifierEphemeralMdocSession? = null
    private var sessionDeadline: ScheduledFuture<*>? = null
    private var pendingSessionEstablishment: ByteArray? = null
    private var blePermissionsGranted = false
    private var cameraPermissionGranted = false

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

    fun startScanning(
        activity: Activity,
        hasBlePermissions: Boolean,
        hasCameraPermission: Boolean = false,
        previewSurface: Surface? = null,
    ) {
        synchronized(lock) {
            blePermissionsGranted = hasBlePermissions
            cameraPermissionGranted = hasCameraPermission
        }
        val nfcEnabled = runCatching { nfcReader.enable(activity) }.getOrDefault(false)
        val nfcStatus = if (nfcEnabled) VerifierRadioStatus.SCANNING else VerifierRadioStatus.UNAVAILABLE
        val bleStatus = if (hasBlePermissions) {
            VerifierRadioStatus.SCANNING
        } else {
            VerifierRadioStatus.PERMISSION_REQUIRED
        }
        val cameraStatus = startCameraScanner(hasCameraPermission, previewSurface)
        _state.update {
            it.copy(
                scanningActive = true,
                refusal = null,
                nfcStatus = nfcStatus,
                bleStatus = bleStatus,
                cameraStatus = cameraStatus,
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

    fun updateCameraPermission(hasCameraPermission: Boolean, previewSurface: Surface? = null) {
        synchronized(lock) { cameraPermissionGranted = hasCameraPermission }
        if (!_state.value.scanningActive) return
        val cameraStatus = startCameraScanner(hasCameraPermission, previewSurface)
        _state.update { it.copy(cameraStatus = cameraStatus) }
    }

    fun onActivityResume(activity: Activity) {
        if (!_state.value.scanningActive) return
        val nfcEnabled = runCatching { nfcReader.enable(activity) }.getOrDefault(false)
        val hasBle = synchronized(lock) { blePermissionsGranted }
        val hasCamera = synchronized(lock) { cameraPermissionGranted }
        val cameraStatus = startCameraScanner(hasCamera, previewSurface = null)
        _state.update {
            it.copy(
                nfcStatus = if (nfcEnabled) VerifierRadioStatus.SCANNING else VerifierRadioStatus.UNAVAILABLE,
                bleStatus = if (hasBle) VerifierRadioStatus.SCANNING else VerifierRadioStatus.PERMISSION_REQUIRED,
                cameraStatus = cameraStatus,
            )
        }
    }

    fun onActivityPause(activity: Activity) {
        runCatching { nfcReader.disable(activity) }
        stopCameraScanner()
        closeBleTransport()
        if (_state.value.scanningActive) {
            _state.update {
                it.copy(
                    nfcStatus = VerifierRadioStatus.IDLE,
                    bleStatus = VerifierRadioStatus.IDLE,
                    cameraStatus = VerifierRadioStatus.IDLE,
                )
            }
        }
    }

    fun connectBleCentral(serviceUuid: UUID, expectedIdent: ByteArray): Boolean {
        val hasPermissions = synchronized(lock) { blePermissionsGranted }
        if (!hasPermissions) {
            _state.update { it.copy(bleStatus = VerifierRadioStatus.PERMISSION_REQUIRED) }
            return false
        }
        closeBleTransport(clearPendingRequest = false)
        lateinit var transport: Iso18013BleCentralTransport
        val listener = object : Iso18013BleCentralTransport.Listener {
            override fun onConnected() {
                val requestBytes = synchronized(lock) {
                    if (bleTransport !== transport) return
                    _state.update { it.copy(bleStatus = VerifierRadioStatus.CONNECTED) }
                    pendingSessionEstablishment?.copyOf().also {
                        pendingSessionEstablishment?.fill(0)
                        pendingSessionEstablishment = null
                    }
                }
                if (requestBytes != null) {
                    try {
                        if (!runCatching { transport.sendRequest(requestBytes) }.getOrDefault(false)) {
                            failExchange(transport = transport)
                        }
                    } finally {
                        requestBytes.fill(0)
                    }
                }
            }

            override fun onResponseReceived(payload: ByteArray) {
                handleIncomingBleResponse(payload, transport)
            }

            override fun onDisconnected() = failExchange(transport = transport)

            override fun onError(error: Throwable) = failExchange(transport = transport)
        }
        transport = Iso18013BleCentralTransport(context, serviceUuid, expectedIdent, listener)
        synchronized(lock) { bleTransport = transport }
        return try {
            transport.startScan()
            synchronized(lock) {
                if (bleTransport === transport) {
                    _state.update { it.copy(bleStatus = VerifierRadioStatus.SCANNING) }
                }
            }
            true
        } catch (_: Throwable) {
            failExchange(transport = transport)
            false
        }
    }

    fun sendRequest(payload: ByteArray): Boolean {
        val transport = synchronized(lock) { bleTransport }
        val sent = transport != null && runCatching { transport.sendRequest(payload) }.getOrDefault(false)
        if (!sent) failExchange(transport = transport)
        return sent
    }

    fun stopScanning(activity: Activity?) {
        if (activity != null) {
            runCatching { nfcReader.disable(activity) }
        }
        stopCameraScanner()
        closeBleTransport()
        _state.update { VerifierRadioState(refusal = it.refusal) }
    }

    internal fun handleHandoverSelect(handover: Iso18013HandoverSelect) {
        var eDeviceKeyBytes: ByteArray? = null
        var expectedIdent: ByteArray? = null
        var handoverCbor: ByteArray? = null
        try {
            eDeviceKeyBytes = Iso18013BleCentralFramer.extractEDeviceKeyBytes(handover.deviceEngagementCbor)
            expectedIdent = Iso18013BleCentralFramer.deriveExpectedBleIdent(eDeviceKeyBytes)
            handoverCbor = WalletOwnedMdocEngagement.nfcStaticHandover(handover.rawNdefMessage)
            prepareEphemeralSession(handover.deviceEngagementCbor, eDeviceKeyBytes, handoverCbor)
            connectBleCentral(handover.bleServiceUuid, expectedIdent)
        } catch (error: Throwable) {
            closeActiveSession()
            _state.update { it.copy(bleStatus = VerifierRadioStatus.UNAVAILABLE, handoverDetected = false, refusal = refusalFor(error)) }
        } finally {
            eDeviceKeyBytes?.fill(0)
            expectedIdent?.fill(0)
            handoverCbor?.fill(0)
            handover.deviceEngagementCbor.fill(0)
            handover.rawNdefMessage.fill(0)
        }
    }

    internal fun handleScannedQrEngagement(scanned: ScannedMdocQrEngagement) {
        var expectedIdent: ByteArray? = null
        try {
            expectedIdent = Iso18013BleCentralFramer.deriveExpectedBleIdent(scanned.eDeviceKeyBytes)
            prepareEphemeralSession(scanned.deviceEngagementCbor, scanned.eDeviceKeyBytes, handoverCbor = null)
            _state.update { it.copy(cameraStatus = VerifierRadioStatus.IDLE) }
            connectBleCentral(scanned.bleServiceUuid, expectedIdent)
        } catch (error: Throwable) {
            closeActiveSession()
            _state.update { it.copy(bleStatus = VerifierRadioStatus.UNAVAILABLE, handoverDetected = false, refusal = refusalFor(error)) }
        } finally {
            expectedIdent?.fill(0)
            scanned.wipe()
        }
    }

    internal fun handleIncomingBleResponse(payload: ByteArray, transport: Iso18013BleCentralTransport? = null) {
        val (session, responseTransport) = synchronized(lock) {
            if (transport != null && bleTransport !== transport) {
                payload.fill(0)
                return
            }
            val session = detachActiveSession()
            val responseTransport = if (session != null) {
                _state.update { it.copy(handoverDetected = false) }
                bleTransport.also { bleTransport = null }
            } else null
            session to responseTransport
        }
        var delivered: ByteArray? = null
        var transcript: ByteArray? = null
        var handedOffPrivateKey: PrivateKey? = null
        try {
            if (session == null) {
                failExchange()
                return
            }
            delivered = session.decryptDeviceSessionData(payload)
            transcript = session.sessionTranscriptCopy()
            handedOffPrivateKey = session.takeReaderPrivateKey()
            onResponsePayload(delivered, transcript, handedOffPrivateKey)
            handedOffPrivateKey = null
        } catch (error: Throwable) {
            runCatching { handedOffPrivateKey?.destroy() }
            handedOffPrivateKey = null
            val refusal = if (error is HolderDeclined) RefusalCode.HOLDER_DECLINED else RefusalCode.EXCHANGE_FAILED
            _state.update { it.copy(bleStatus = VerifierRadioStatus.UNAVAILABLE, handoverDetected = false, refusal = refusal) }
        } finally {
            delivered?.fill(0)
            transcript?.fill(0)
            runCatching { session?.close() }
            runCatching { responseTransport?.close() }
            payload.fill(0)
        }
    }

    internal fun hasActiveSessionForTest(): Boolean = synchronized(lock) { activeSession != null }

    internal fun hasActiveBleTransportForTest(): Boolean = synchronized(lock) { bleTransport != null }

    internal fun pendingSessionEstablishmentForTest(): ByteArray? = synchronized(lock) {
        pendingSessionEstablishment?.copyOf()
    }

    private fun prepareEphemeralSession(
        deviceEngagementCbor: ByteArray,
        eDeviceKeyBytes: ByteArray,
        handoverCbor: ByteArray?,
    ) {
        val signer = readerRequestSigner ?: throw ReaderKeyUnprovisioned()
        val session = VerifierEphemeralMdocSession.establish(deviceEngagementCbor, eDeviceKeyBytes, handoverCbor)
        val establishment = try {
            val transcript = session.sessionTranscriptCopy()
            val request = try {
                signer(transcript)
            } finally {
                transcript.fill(0)
            }
            try {
                session.buildSessionEstablishment(request)
            } finally {
                request.fill(0)
            }
        } catch (error: Throwable) {
            session.close()
            throw error
        }
        val previousTransport = synchronized(lock) {
            val previousTransport = bleTransport
            bleTransport = null
            detachActiveSession()?.close()
            activeSession = session
            pendingSessionEstablishment = establishment
            _state.update { it.copy(handoverDetected = true, refusal = null) }
            sessionDeadline = DEADLINES.schedule(
                { failExchange(session = session) }, sessionDeadlineMillis, TimeUnit.MILLISECONDS,
            )
            previousTransport
        }
        runCatching { previousTransport?.close() }
    }

    private class ReaderKeyUnprovisioned : IllegalStateException("No reader key/certificate is provisioned")

    private fun refusalFor(error: Throwable): RefusalCode = when (error) {
        is ReaderKeyUnprovisioned -> RefusalCode.READER_KEY_UNAVAILABLE
        is ReaderRefused -> error.code
        else -> RefusalCode.EXCHANGE_FAILED
    }

    private fun startCameraScanner(hasCameraPermission: Boolean, previewSurface: Surface?): VerifierRadioStatus {
        stopCameraScanner()
        if (!hasCameraPermission) {
            return VerifierRadioStatus.PERMISSION_REQUIRED
        }
        val scanner = CameraQrEngagementScanner(
            context = context,
            onEngagement = { scanned -> handleScannedQrEngagement(scanned) },
            onError = { _state.update { it.copy(cameraStatus = VerifierRadioStatus.UNAVAILABLE) } },
        )
        synchronized(lock) { qrScanner = scanner }
        return try {
            scanner.start(previewSurface)
            VerifierRadioStatus.SCANNING
        } catch (_: Throwable) {
            runCatching { scanner.stop() }
            synchronized(lock) {
                if (qrScanner === scanner) qrScanner = null
            }
            VerifierRadioStatus.UNAVAILABLE
        }
    }

    private fun stopCameraScanner() {
        val current = synchronized(lock) {
            qrScanner.also { qrScanner = null }
        }
        runCatching { current?.stop() }
    }

    /** Called with [lock] held. */
    private fun detachActiveSession(): VerifierEphemeralMdocSession? {
        sessionDeadline?.cancel(false)
        sessionDeadline = null
        pendingSessionEstablishment?.fill(0)
        pendingSessionEstablishment = null
        return activeSession.also { activeSession = null }
    }

    private fun closeActiveSession() {
        val session = synchronized(lock) { detachActiveSession() }
        runCatching { session?.close() }
    }

    private fun failExchange(
        transport: Iso18013BleCentralTransport? = null,
        session: VerifierEphemeralMdocSession? = null,
    ) {
        val (radio, exchange) = synchronized(lock) {
            if (transport != null && bleTransport !== transport) return
            if (session != null && activeSession !== session) return
            if (activeSession != null || _state.value.handoverDetected) {
                _state.update {
                    it.copy(
                        bleStatus = VerifierRadioStatus.UNAVAILABLE,
                        handoverDetected = false,
                        refusal = RefusalCode.EXCHANGE_FAILED,
                    )
                }
            } else {
                _state.update { it.copy(bleStatus = VerifierRadioStatus.UNAVAILABLE) }
            }
            val radio = bleTransport
            bleTransport = null
            radio to detachActiveSession()
        }
        runCatching { radio?.close() }
        runCatching { exchange?.close() }
    }

    private fun closeBleTransport(clearPendingRequest: Boolean = true) {
        val (radio, exchange) = synchronized(lock) {
            val radio = bleTransport
            bleTransport = null
            radio to if (clearPendingRequest) detachActiveSession() else null
        }
        runCatching { radio?.close() }
        runCatching { exchange?.close() }
    }

    private companion object {
        val DEADLINES = ScheduledThreadPoolExecutor(1) { work ->
            Thread(work, "verifier-session-deadline").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
    }
}
