package bg.openwallet.synthetic.wallet.proximity

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.view.Surface
import java.net.URI
import java.net.URLDecoder
import java.util.Base64
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/** Parsed QR engagement payload for ISO/IEC 18013-5 (`mdoc:`) or OpenID4VP (`openid4vp://`). */
sealed interface ParsedEngagementUri {
    val rawUri: String

    data class MdocDeviceEngagement(
        override val rawUri: String,
        val encodedCbor: String,
        val cborBytes: ByteArray,
    ) : ParsedEngagementUri {
        override fun equals(other: Any?): Boolean =
            other is MdocDeviceEngagement &&
                rawUri == other.rawUri &&
                encodedCbor == other.encodedCbor &&
                cborBytes.contentEquals(other.cborBytes)

        override fun hashCode(): Int {
            var result = rawUri.hashCode()
            result = 31 * result + encodedCbor.hashCode()
            result = 31 * result + cborBytes.contentHashCode()
            return result
        }
    }

    data class OpenId4VpRequest(
        override val rawUri: String,
        val clientId: String,
        val requestUri: String?,
        val requestJwt: String?,
        val parameters: Map<String, String>,
    ) : ParsedEngagementUri
}

/** Pure-Kotlin validator/parser for QR engagement URIs (`mdoc:` and `openid4vp://`). */
object EngagementUriParser {
    private const val MAX_URI_LENGTH = 8192
    private const val MAX_MDOC_CBOR_BYTES = 4096
    private val BASE64URL_NO_PAD = Regex("^[A-Za-z0-9_-]+$")
    private val COMPACT_JWS = Regex("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")

    fun parse(raw: String): ParsedEngagementUri {
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty() && trimmed.length <= MAX_URI_LENGTH) {
            "Engagement URI must be between 1 and $MAX_URI_LENGTH characters"
        }
        require(trimmed.none { it.code < 0x20 || it.code == 0x7F }) {
            "Engagement URI must not contain control characters"
        }
        return when {
            trimmed.startsWith("mdoc:") -> parseMdoc(trimmed)
            trimmed.startsWith("openid4vp://") || trimmed.startsWith("mdoc-openid4vp://") -> parseOpenId4Vp(trimmed)
            else -> throw IllegalArgumentException("Unsupported engagement URI scheme")
        }
    }

    private fun parseMdoc(raw: String): ParsedEngagementUri.MdocDeviceEngagement {
        val encoded = raw.removePrefix("mdoc:")
        require(encoded.isNotEmpty() && BASE64URL_NO_PAD.matches(encoded)) {
            "Invalid ISO/IEC 18013-5 mdoc Base64URL payload"
        }
        val decoded = try {
            Base64.getUrlDecoder().decode(encoded)
        } catch (error: IllegalArgumentException) {
            throw IllegalArgumentException("Malformed Base64URL in mdoc URI", error)
        }
        require(decoded.isNotEmpty() && decoded.size <= MAX_MDOC_CBOR_BYTES) {
            "Decoded mdoc DeviceEngagement CBOR must be 1..$MAX_MDOC_CBOR_BYTES bytes"
        }
        return ParsedEngagementUri.MdocDeviceEngagement(raw, encoded, decoded)
    }

    private fun parseOpenId4Vp(raw: String): ParsedEngagementUri.OpenId4VpRequest {
        val uri = try {
            URI(raw)
        } catch (error: Exception) {
            throw IllegalArgumentException("Malformed OpenID4VP URI", error)
        }
        val query = uri.rawQuery?.takeIf(String::isNotBlank)
            ?: throw IllegalArgumentException("OpenID4VP URI must include query parameters")
        val parameters = linkedMapOf<String, String>()
        for (pair in query.split('&')) {
            if (pair.isBlank()) continue
            val separator = pair.indexOf('=')
            require(separator > 0) { "Malformed OpenID4VP query parameter" }
            val key = URLDecoder.decode(pair.substring(0, separator), Charsets.UTF_8.name())
            val value = URLDecoder.decode(pair.substring(separator + 1), Charsets.UTF_8.name())
            require(key !in parameters) { "Duplicate OpenID4VP query parameter: $key" }
            parameters[key] = value
        }
        val clientId = parameters["client_id"]?.takeIf(String::isNotBlank)
            ?: throw IllegalArgumentException("OpenID4VP URI is missing client_id")
        val requestUri = parameters["request_uri"]?.takeIf(String::isNotBlank)
        val requestJwt = parameters["request"]?.takeIf(String::isNotBlank)
        require(requestUri != null || requestJwt != null) {
            "OpenID4VP URI must include request_uri or request"
        }
        if (requestUri != null) {
            val parsedRequestUri = try {
                URI(requestUri)
            } catch (error: Exception) {
                throw IllegalArgumentException("Malformed OpenID4VP request_uri", error)
            }
            require(parsedRequestUri.scheme.equals("https", ignoreCase = true) && !parsedRequestUri.host.isNullOrBlank()) {
                "OpenID4VP request_uri must use HTTPS with a host"
            }
        }
        if (requestJwt != null) {
            require(COMPACT_JWS.matches(requestJwt)) {
                "OpenID4VP request parameter must be a compact JWS"
            }
        }
        return ParsedEngagementUri.OpenId4VpRequest(
            rawUri = raw,
            clientId = clientId,
            requestUri = requestUri,
            requestJwt = requestJwt,
            parameters = parameters.toMap(),
        )
    }
}

/**
 * Android Camera2 live frame capture controller for scanning QR engagement payloads.
 */
class CameraQrEngagementScanner(
    private val context: Context,
    private val frameDecoder: (lumaPlane: ByteArray, width: Int, height: Int) -> String? = { _, _, _ -> null },
    private val onEngagement: (ParsedEngagementUri) -> Unit,
    private val onError: (Throwable) -> Unit,
    private val captureWidth: Int = 1280,
    private val captureHeight: Int = 720,
) {
    private val active = AtomicBoolean(false)
    private val delivered = AtomicBoolean(false)

    private var backgroundThread: HandlerThread? = null
    private var backgroundHandler: Handler? = null
    private var imageReader: ImageReader? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null

    @SuppressLint("MissingPermission")
    fun start(previewSurface: Surface? = null) {
        if (!active.compareAndSet(false, true)) return
        delivered.set(false)

        val manager = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
            ?: run {
                active.set(false)
                onError(IllegalStateException("CameraManager unavailable"))
                return
            }
        val cameraId = selectBackCameraId(manager)
            ?: run {
                active.set(false)
                onError(IllegalStateException("No camera available for QR engagement scanning"))
                return
            }

        val thread = HandlerThread("bgow-camera-qr").apply { start() }
        val handler = Handler(thread.looper)
        val reader = ImageReader.newInstance(captureWidth, captureHeight, ImageFormat.YUV_420_888, 2).apply {
            setOnImageAvailableListener({ availableReader ->
                val image = availableReader.acquireLatestImage() ?: return@setOnImageAvailableListener
                try {
                    if (delivered.get()) return@setOnImageAvailableListener
                    val yPlane = image.planes[0]
                    val buffer = yPlane.buffer
                    val bytes = ByteArray(buffer.remaining())
                    buffer.get(bytes)
                    val decodedText = frameDecoder(bytes, image.width, image.height) ?: return@setOnImageAvailableListener
                    val parsed = EngagementUriParser.parse(decodedText)
                    if (delivered.compareAndSet(false, true)) {
                        onEngagement(parsed)
                        stop()
                    }
                } catch (error: Throwable) {
                    onError(error)
                } finally {
                    image.close()
                }
            }, handler)
        }

        backgroundThread = thread
        backgroundHandler = handler
        imageReader = reader

        manager.openCamera(
            cameraId,
            object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    if (!active.get()) {
                        camera.close()
                        return
                    }
                    cameraDevice = camera
                    startCaptureSession(camera, reader.surface, previewSurface, handler)
                }

                override fun onDisconnected(camera: CameraDevice) {
                    camera.close()
                    stop()
                }

                override fun onError(camera: CameraDevice, error: Int) {
                    camera.close()
                    stop()
                    this@CameraQrEngagementScanner.onError(
                        IllegalStateException("Camera2 device error $error"),
                    )
                }
            },
            handler,
        )
    }

    fun stop() {
        if (!active.compareAndSet(true, false)) return
        runCatching { captureSession?.close() }
        runCatching { cameraDevice?.close() }
        runCatching { imageReader?.close() }
        captureSession = null
        cameraDevice = null
        imageReader = null
        backgroundThread?.quitSafely()
        backgroundThread = null
        backgroundHandler = null
    }

    private fun startCaptureSession(
        camera: CameraDevice,
        analysisSurface: Surface,
        previewSurface: Surface?,
        handler: Handler,
    ) {
        val targets = buildList {
            add(analysisSurface)
            if (previewSurface != null) add(previewSurface)
        }
        val outputs = targets.map(::OutputConfiguration)
        val executor = Executor { command -> handler.post(command) }
        val configuration = SessionConfiguration(
            SessionConfiguration.SESSION_REGULAR,
            outputs,
            executor,
            object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(session: CameraCaptureSession) {
                    if (!active.get()) {
                        session.close()
                        return
                    }
                    captureSession = session
                    val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                        targets.forEach(::addTarget)
                        set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                    }.build()
                    session.setRepeatingRequest(request, null, handler)
                }

                override fun onConfigureFailed(session: CameraCaptureSession) {
                    stop()
                    onError(IllegalStateException("Camera2 capture session configuration failed"))
                }
            },
        )
        camera.createCaptureSession(configuration)
    }

    private fun selectBackCameraId(manager: CameraManager): String? {
        val ids = manager.cameraIdList
        return ids.firstOrNull { id ->
            manager.getCameraCharacteristics(id)
                .get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
        } ?: ids.firstOrNull()
    }
}
