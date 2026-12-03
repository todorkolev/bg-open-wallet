package bg.openwallet.attestationprovider

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

private const val H2_DEFAULT_WINDOW = 65_535
private const val H2_FRAME_BYTES = 16_384
private const val H2_STREAM = 1
private const val MAX_H2_CONTROL_FRAMES = 16
private const val MAX_H2_WINDOW_UPDATE_FRAMES = 256

private data class Header(val name: String, val value: String)
private data class RawRequest(val headers: List<Header>, val body: ByteArray, val completedAtNanos: Long) {
    fun value(name: String): String? = headers.filter { it.name == name }.singleOrNull()?.value
}
private data class WireResponse(
    val status: Int, val headers: List<Header>, val body: ByteArray, val timed: Boolean,
    val grantJti: String? = null, val releaseDeadline: Instant? = null,
)
private class RequestWireFailure(
    val requestHeaders: List<Header>, val path: String?, val completedAtNanos: Long, val genericRefusal: Boolean = false,
) : RuntimeException()

internal data class ResponseReleaseTiming(val requestCompleteNanos: Long, val responseReleaseNanos: Long)

internal fun requireExchangeTime(deadline: Long): Long = (deadline - System.nanoTime()).also {
    if (it <= 0) throw SocketTimeoutException("HTTP/2 exchange deadline exceeded")
}

/**
 * Component-owned inner HTTP/2 ingress. TLS termination supplies the authenticated h2 connection;
 * this layer deliberately sees raw frames so HPACK/framing failures cannot bypass padded timing.
 */
internal class CanonicalH2Server(
    private val service: AttestationService,
    tlsMaterial: TlsServerMaterial,
    bindAddress: InetAddress = InetAddress.getLoopbackAddress(),
    port: Int = 0,
    private val random: SecureRandom = SecureRandom(),
    private val exchangeTimeout: Duration = Duration.ofSeconds(30),
    maxConcurrentExchanges: Int = 32,
    private val onResponseRelease: ((ResponseReleaseTiming) -> Unit)? = null,
    private val nonceSources: NonceSourcePolicy = NonceSourcePolicy.DEFAULT,
) : AutoCloseable {
    private val tlsSockets = tlsContext(tlsMaterial).socketFactory
    private val server = ServerSocket(port, 50, bindAddress)
    private val running = AtomicBoolean(true)
    private val executor = Executors.newVirtualThreadPerTaskExecutor()
    private val permits = Semaphore(maxConcurrentExchanges)
    private val deadlines = ScheduledThreadPoolExecutor(1).apply { removeOnCancelPolicy = true }
    private val active = ConcurrentHashMap.newKeySet<Socket>()

    private val acceptor = Thread.ofVirtual().name("svc-attest-h2-accept").start {
        while (running.get()) {
            val socket = try { server.accept() } catch (_: java.net.SocketException) { break }
            val deadline = System.nanoTime() + exchangeTimeout.toNanos()
            if (!permits.tryAcquire()) {
                closeSocket(socket)
                continue
            }
            active.add(socket)
            executor.execute {
                val worker = Thread.currentThread()
                val timeout = deadlines.schedule({
                    // Close the underlying TCP socket without waiting for the TLS layer or the worker.
                    closeSocket(socket)
                    worker.interrupt()
                }, deadline - System.nanoTime(), TimeUnit.NANOSECONDS)
                try {
                    handle(socket, deadline)
                } catch (_: IOException) {
                    // TLS or transport failure before a request could be attributed.
                } finally {
                    timeout.cancel(false)
                    closeSocket(socket)
                    active.remove(socket)
                    permits.release()
                }
            }
        }
    }
    val localPort: Int get() = server.localPort
    internal fun availablePermits(): Int = permits.availablePermits()

    override fun close() {
        if (!running.getAndSet(false)) return
        server.close()
        acceptor.join()
        active.forEach(::closeSocket)
        executor.close()
        deadlines.shutdownNow()
    }

    private fun closeSocket(socket: Socket) {
        try { socket.close() } catch (_: IOException) { }
    }

    private fun handle(socket: Socket, deadline: Long) {
        val nonceSource = nonceSources.source(socket.inetAddress)
        requireExchangeTime(deadline)
        val layered = tlsSockets.createSocket(socket, socket.inetAddress.hostAddress, socket.port, true) as SSLSocket
        layered.use { tls ->
            tls.useClientMode = false
            tls.enabledProtocols = arrayOf("TLSv1.3")
            tls.enabledCipherSuites = arrayOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384")
            tls.sslParameters = tls.sslParameters.apply {
                applicationProtocols = arrayOf("h2")
                useCipherSuitesOrder = true
            }
            tls.soTimeout = 5_000
            tls.startHandshake()
            val sni = (tls.session as? ExtendedSSLSession)?.requestedServerNames?.singleOrNull() as? SNIHostName
            if (tls.applicationProtocol != "h2" || sni?.asciiName != "attest.bg-open-wallet.test" || tls.session.protocol != "TLSv1.3") return
            tls.soTimeout = 0
            tls.tcpNoDelay = true
            val input = BufferedInputStream(tls.getInputStream())
            val output = BufferedOutputStream(tls.getOutputStream())
            val flow = FlowControl(input, output, deadline)
            try {
                try {
                    val request = readRequest(flow)
                    flow.writeResponse(route(request, deadline, nonceSource), request.completedAtNanos)
                } catch (failure: RequestWireFailure) {
                    val response = if (failure.genericRefusal) generic(404) else attributedFailure(failure.path, failure.requestHeaders)
                    if (response != null) flow.writeResponse(response, failure.completedAtNanos)
                }
            } catch (_: Exception) {
                // An unframeable or unauthenticated message cannot be attributed; close without an oracle.
            } finally {
                try {
                    requireExchangeTime(deadline)
                    writeFrame(output, 7, 0, 0, ByteBuffer.allocate(8).putInt(1).putInt(0).array())
                    output.flush()
                } catch (_: Exception) { }
                // This profile prohibits TLS session resumption across its fixed one-request connections.
                tls.session.invalidate()
            }
        }
    }

    private fun readRequest(flow: FlowControl): RawRequest {
        flow.start()
        val headerFrame = flow.readStreamFrame()
        if (headerFrame.type != 1 || headerFrame.stream != 1 || headerFrame.flags and 4 == 0 || headerFrame.flags and (8 or 32) != 0) throw EOFException()
        val headers = try { decodeNeverIndexed(headerFrame.payload) } catch (_: Exception) {
            throw RequestWireFailure(emptyList(), null, System.nanoTime())
        }
        val path = headers.singleOrNull { it.name == ":path" }?.value
        try { validateHeaderShape(headers) } catch (_: Exception) {
            throw RequestWireFailure(headers, path, System.nanoTime())
        }
        if (headerFrame.flags and 1 != 0) return RawRequest(headers, ByteArray(0), System.nanoTime())
        val declared = when (path) {
            java.net.URI(service.nonceEndpoint()).rawPath -> CanonicalAttestationProfile.nonceRequestBytes
            java.net.URI(service.credentialEndpoint()).rawPath -> CanonicalAttestationProfile.credentialRequestBytes
            else -> throw RequestWireFailure(headers, path, System.nanoTime(), genericRefusal = true)
        }
        if (headers.singleOrNull { it.name == "content-length" }?.value != declared.toString()) {
            throw RequestWireFailure(headers, path, System.nanoTime())
        }
        val body = ByteArray(declared)
        var offset = 0
        while (true) {
            val frame = flow.readStreamFrame()
            val receivedAt = System.nanoTime()
            val end = offset + frame.payload.size
            if (frame.type != 0 || frame.stream != 1 || frame.flags and 8 != 0 || frame.payload.size != minOf(H2_FRAME_BYTES, declared - offset) ||
                (frame.flags and 1 != 0) != (end == declared)) {
                throw RequestWireFailure(headers, path, receivedAt)
            }
            frame.payload.copyInto(body, offset)
            if (end == declared) return RawRequest(headers, body, receivedAt)
            offset = end
        }
    }

    private fun validateHeaderShape(headers: List<Header>) {
        if (headers.map(Header::name).distinct().size != headers.size || headers.any { it.name != it.name.lowercase() } ||
            headers.take(4).map(Header::name) != listOf(":method", ":scheme", ":authority", ":path") ||
            headers.drop(4).any { it.name.startsWith(':') }) throw ProtocolFailure(FailureReason.WRONG_HEADER)
    }

    private fun route(request: RawRequest, deadline: Long, nonceSource: String? = null): WireResponse {
        val path = request.value(":path") ?: return generic(404)
        if (path == "/.well-known/openid-credential-issuer") {
            if (request.value(":method") != "GET" || request.value(":scheme") != "https" ||
                request.value(":authority") != "attest.bg-open-wallet.test" || request.body.isNotEmpty()) return generic(404)
            return WireResponse(200, listOf(Header("content-type", "application/json"), Header("cache-control", "public, max-age=900, must-revalidate")), service.metadata().bytes(), false)
        }
        if (path == java.net.URI(service.nonceEndpoint()).rawPath) return timedEndpoint(request, deadline, nonce = true, nonceSource = nonceSource)
        if (path == java.net.URI(service.credentialEndpoint()).rawPath) return timedEndpoint(request, deadline, nonce = false)
        return generic(404)
    }

    private fun timedEndpoint(request: RawRequest, deadline: Long, nonce: Boolean, nonceSource: String? = null): WireResponse = try {
        if (nonce) {
            requireHeaders(request, CanonicalAttestationProfile.nonceRequestHeaders, CanonicalAttestationProfile.nonceRequestBytes)
            val result = service.nonceResponse(ExactBytes(request.body), nonceSource)
            padded(200, result.body, CanonicalAttestationProfile.nonceResponseBytes).copy(releaseDeadline = result.expiresAt)
        } else {
            requireHeaders(request, CanonicalAttestationProfile.credentialRequestHeaders, CanonicalAttestationProfile.credentialRequestBytes)
            val authorization = request.value("authorization") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            if (!authorization.startsWith("DPoP ") || authorization.length <= 5) throw ProtocolFailure(FailureReason.WRONG_HEADER)
            val dpop = request.value("dpop") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            val command = CredentialRequest(service.runId(), service.credentialEndpoint(), authorization.substring(5), dpop, ExactBytes(request.body))
            val result = service.credential(command, deadline)
            padded(200, result.response, CanonicalAttestationProfile.credentialResponseBytes).copy(grantJti = result.grantJti, releaseDeadline = result.releaseDeadline)
        }
    } catch (failure: ProtocolFailure) {
        error(failure.reason, if (nonce) CanonicalAttestationProfile.nonceResponseBytes else CanonicalAttestationProfile.credentialResponseBytes)
    }

    private fun requireHeaders(request: RawRequest, expected: List<String>, bytes: Int) {
        if (request.headers.map(Header::name) != expected || request.value(":method") != "POST" || request.value(":scheme") != "https" ||
            request.value(":authority") != "attest.bg-open-wallet.test" || request.value("content-encoding") != "bgow-pad-v1" ||
            request.value("accept-encoding") != "bgow-pad-v1" || request.value("cache-control") != "no-store" ||
            request.value("content-length") != bytes.toString() || request.body.size != bytes ||
            (bytes == CanonicalAttestationProfile.credentialRequestBytes && request.value("content-type") != "application/json")) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
    }

    private fun attributedFailure(path: String?, headers: List<Header>): WireResponse? {
        val authenticated = headers.any { it.name == "authorization" && it.value.startsWith("DPoP ") } && headers.any { it.name == "dpop" }
        return when {
            path == java.net.URI(service.credentialEndpoint()).rawPath && authenticated -> error(FailureReason.WRONG_HEADER, CanonicalAttestationProfile.credentialResponseBytes)
            path == java.net.URI(service.nonceEndpoint()).rawPath -> error(FailureReason.WRONG_HEADER, CanonicalAttestationProfile.nonceResponseBytes)
            else -> null
        }
    }

    private fun padded(status: Int, body: ExactBytes, size: Int): WireResponse = WireResponse(status,
        listOf(Header("content-type", "application/json"), Header("content-encoding", "bgow-pad-v1"),
            Header("content-length", size.toString()), Header("cache-control", "no-store")), body.bytes(), true)
    private fun error(reason: FailureReason, size: Int): WireResponse {
        val inner = Jcs.encode(JSON.createObjectNode().put("error", when (reason) {
            FailureReason.INVALID_NONCE -> "invalid_nonce"
            else -> reason.name.lowercase()
        }))
        val status = when (reason) {
            FailureReason.WRONG_ATH, FailureReason.WRONG_KEY -> 401
            FailureReason.NONCE_CAPACITY -> 429
            else -> 400
        }
        return padded(status, BgowPad.encode(inner, size, random), size)
    }
    private fun generic(status: Int): WireResponse = WireResponse(status, listOf(Header("content-type", "application/json"),
        Header("cache-control", "no-store")), Jcs.encode(JSON.createObjectNode().put("error", "not_found")), false)

    private fun awaitResponseRelease(completedAt: Long) {
        val minimum = TimeUnit.MILLISECONDS.toNanos(CanonicalAttestationProfile.releaseMinimumMillis)
        val maximum = TimeUnit.MILLISECONDS.toNanos(CanonicalAttestationProfile.releaseMaximumMillis)
        var now = System.nanoTime()
        while (now - completedAt < minimum) {
            Thread.sleep(Duration.ofNanos(minimum - (now - completedAt)))
            now = System.nanoTime()
        }
        if (now - completedAt > maximum) throw ReleaseDeadlineExceeded()
    }

    /** One request per connection. Control frames can arrive during either DATA direction. */
    private inner class FlowControl(
        private val input: BufferedInputStream,
        private val output: BufferedOutputStream,
        private val deadline: Long,
    ) {
        private var peerInitialWindow = H2_DEFAULT_WINDOW
        private var outboundStream = H2_DEFAULT_WINDOW.toLong()
        private var outboundConnection = H2_DEFAULT_WINDOW.toLong()
        private val receiveWindow = maxOf(H2_DEFAULT_WINDOW, CanonicalAttestationProfile.credentialRequestBytes)
        private var inboundStream = receiveWindow
        private var inboundConnection = receiveWindow
        private var requestEnded = false
        private var controlFrames = 0
        private var windowUpdateFrames = 0

        fun start() {
            requireExchangeTime(deadline)
            val preface = input.readNBytes(24)
            if (!preface.contentEquals("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))) throw EOFException()
            val settings = nextFrame()
            if (settings.type != 4 || settings.flags != 0) throw EOFException()
            applySettings(settings, initial = true)

            val localSettings = ByteBuffer.allocate(12).putShort(1).putInt(0).putShort(4).putInt(receiveWindow).array()
            writeFrame(output, 4, 0, 0, localSettings)
            if (receiveWindow > H2_DEFAULT_WINDOW) {
                writeFrame(output, 8, 0, 0, ByteBuffer.allocate(4).putInt(receiveWindow - H2_DEFAULT_WINDOW).array())
            }
            writeFrame(output, 4, 1, 0, ByteArray(0))
            output.flush()
        }

        fun readStreamFrame(): Frame {
            while (true) {
                val frame = nextFrame()
                if (handleControl(frame)) continue
                trackRequest(frame)
                return frame
            }
        }

        fun writeResponse(response: WireResponse, completedAt: Long) {
            requireExchangeTime(deadline)
            if (response.timed) awaitResponseRelease(completedAt)
            val released = try {
                requireResponseRelease(response, completedAt)
                response
            } catch (failure: ProtocolFailure) {
                service.purgeSuppressedResponse()
                error(failure.reason, response.body.size)
            }
            val headers = listOf(Header(":status", released.status.toString())) + released.headers
            val headerBlock = encodeNeverIndexed(headers)
            try {
                writeResponseFrames(released, headerBlock, completedAt)
            } catch (failure: ProtocolFailure) {
                service.purgeSuppressedResponse()
                throw failure
            }
        }

        private fun requireResponseOpen(response: WireResponse) {
            requireExchangeTime(deadline)
            if (response.timed && response.status == 200) service.requireResponseReleaseOpen(response.releaseDeadline)
        }

        private fun requireResponseRelease(response: WireResponse, completedAt: Long) {
            requireResponseOpen(response)
            if (response.timed && System.nanoTime() - completedAt >
                TimeUnit.MILLISECONDS.toNanos(CanonicalAttestationProfile.releaseMaximumMillis)) {
                throw ReleaseDeadlineExceeded()
            }
        }

        private fun writeResponseFrames(response: WireResponse, headerBlock: ByteArray, completedAt: Long) {
            val releasedAt = System.nanoTime()
            writeFrame(output, 1, 4, H2_STREAM, headerBlock)
            output.flush()
            if (response.timed) onResponseRelease?.invoke(ResponseReleaseTiming(completedAt, releasedAt))
            val grantJti = response.grantJti
            if (grantJti == null) {
                writeResponseData(response)
            } else {
                // Check the first DATA window before recording any dispatch.
                awaitResponseWindow(minOf(H2_FRAME_BYTES, response.body.size))
                // HEADERS opened the response in the cover window. DATA still needs live authorization.
                service.writeBatchResponse(grantJti, { requireResponseOpen(response) }) {
                    writeResponseData(response, firstFrameChecked = true)
                }
            }
        }

        private fun awaitResponseWindow(count: Int) {
            while (outboundConnection < count || outboundStream < count) {
                val frame = nextFrame()
                if (!handleControl(frame)) {
                    if (frame.type != 0 || requestEnded) throw EOFException()
                    trackRequest(frame)
                }
            }
        }

        private fun writeResponseData(response: WireResponse, firstFrameChecked: Boolean = false) {
            val bodySize = response.body.size
            if (bodySize == 0) writeFrame(output, 0, 1, H2_STREAM, ByteArray(0))
            var offset = 0
            while (offset < bodySize) {
                val count = minOf(H2_FRAME_BYTES, bodySize - offset)
                if (offset > 0 || !firstFrameChecked) {
                    awaitResponseWindow(count)
                }
                requireResponseOpen(response)
                val end = offset + count
                writeFrame(output, 0, if (end == bodySize) 1 else 0, H2_STREAM, response.body.copyOfRange(offset, end))
                outboundConnection -= count
                outboundStream -= count
                offset = end
                output.flush()
            }
            output.flush()
        }

        private fun nextFrame(): Frame {
            requireExchangeTime(deadline)
            val frame = readFrame(input)
            requireExchangeTime(deadline)
            return frame
        }

        private fun trackRequest(frame: Frame) {
            if (frame.type == 0) {
                if (frame.stream != H2_STREAM || requestEnded) throw EOFException()
                inboundStream -= frame.payload.size
                inboundConnection -= frame.payload.size
                if (inboundStream < 0 || inboundConnection < 0) throw EOFException()
            }
            if (frame.stream == H2_STREAM && (frame.type == 0 || frame.type == 1) && frame.flags and 1 != 0) {
                requestEnded = true
            }
        }

        private fun handleControl(frame: Frame): Boolean {
            when (frame.type) {
                4 -> {
                    if (++controlFrames > MAX_H2_CONTROL_FRAMES) throw EOFException()
                    if (frame.flags and 1 != 0) {
                        if (frame.stream != 0 || frame.payload.isNotEmpty()) throw EOFException()
                    } else {
                        applySettings(frame)
                        writeFrame(output, 4, 1, 0, ByteArray(0))
                        output.flush()
                    }
                }
                6 -> {
                    if (++controlFrames > MAX_H2_CONTROL_FRAMES) throw EOFException()
                    if (frame.stream != 0 || frame.payload.size != 8) throw EOFException()
                    if (frame.flags and 1 == 0) {
                        writeFrame(output, 6, 1, 0, frame.payload)
                        output.flush()
                    }
                }
                8 -> {
                    if (++windowUpdateFrames > MAX_H2_WINDOW_UPDATE_FRAMES) throw EOFException()
                    if (frame.payload.size != 4 || (frame.stream != 0 && frame.stream != H2_STREAM)) throw EOFException()
                    val increment = ByteBuffer.wrap(frame.payload).int and Int.MAX_VALUE
                    if (increment == 0) throw EOFException()
                    if (frame.stream == 0) {
                        outboundConnection += increment
                        if (outboundConnection > Int.MAX_VALUE) throw EOFException()
                    } else {
                        outboundStream += increment
                        if (outboundStream > Int.MAX_VALUE) throw EOFException()
                    }
                }
                3 -> {
                    if (frame.stream != H2_STREAM || frame.payload.size != 4) throw EOFException("invalid RST_STREAM")
                    throw EOFException()
                }
                7 -> throw EOFException()
                else -> return false
            }
            return true
        }

        private fun applySettings(frame: Frame, initial: Boolean = false) {
            if (frame.stream != 0 || frame.payload.size % 6 != 0) throw EOFException()
            val settings = ByteBuffer.wrap(frame.payload)
            var headerTableSize: Int? = null
            while (settings.hasRemaining()) {
                val id = settings.short.toInt() and 0xffff
                val value = settings.int
                when (id) {
                    1 -> headerTableSize = value
                    2 -> if (value !in 0..1) throw EOFException()
                    4 -> {
                        if (value < 0) throw EOFException()
                        outboundStream += value.toLong() - peerInitialWindow
                        if (outboundStream > Int.MAX_VALUE) throw EOFException()
                        peerInitialWindow = value
                    }
                    5 -> if (value !in H2_FRAME_BYTES..0xffffff) throw EOFException()
                }
            }
            if ((initial || headerTableSize != null) && headerTableSize != 0) throw EOFException()
        }
    }

    private class ReleaseDeadlineExceeded : RuntimeException()

    private data class Frame(val type: Int, val flags: Int, val stream: Int, val payload: ByteArray)
    private fun readFrame(input: BufferedInputStream): Frame {
        val header = input.readNBytes(9); if (header.size != 9) throw EOFException()
        val length = ((header[0].toInt() and 0xff) shl 16) or ((header[1].toInt() and 0xff) shl 8) or (header[2].toInt() and 0xff)
        if (length > H2_FRAME_BYTES) throw EOFException()
        val stream = ByteBuffer.wrap(header, 5, 4).int and 0x7fffffff
        val payload = input.readNBytes(length); if (payload.size != length) throw EOFException()
        return Frame(header[3].toInt() and 0xff, header[4].toInt() and 0xff, stream, payload)
    }

    private fun writeFrame(output: BufferedOutputStream, type: Int, flags: Int, stream: Int, payload: ByteArray) {
        output.write(byteArrayOf((payload.size ushr 16).toByte(), (payload.size ushr 8).toByte(), payload.size.toByte(), type.toByte(), flags.toByte()))
        output.write(ByteBuffer.allocate(4).putInt(stream).array()); output.write(payload)
    }

    private fun decodeNeverIndexed(block: ByteArray): List<Header> {
        val buffer = ByteBuffer.wrap(block); val result = mutableListOf<Header>()
        while (buffer.hasRemaining()) {
            if ((buffer.get().toInt() and 0xff) != 0x10) throw IllegalArgumentException()
            result += Header(readString(buffer), readString(buffer))
        }
        return result
    }
    private fun readString(buffer: ByteBuffer): String {
        val first = buffer.get().toInt() and 0xff
        if (first and 0x80 != 0) throw IllegalArgumentException("Huffman is prohibited")
        var length = first and 0x7f
        if (length == 0x7f) {
            var shift = 0
            while (true) {
                require(buffer.hasRemaining() && shift <= 28) { "invalid HPACK string length" }
                val next = buffer.get().toInt() and 0xff
                val part = next and 0x7f
                require(part <= (Int.MAX_VALUE - length) ushr shift) { "HPACK string length overflow" }
                length += part shl shift
                if (next and 0x80 == 0) break
                shift += 7
            }
        }
        require(length <= buffer.remaining()) { "HPACK string exceeds header block" }
        val bytes = ByteArray(length)
        buffer.get(bytes)
        return bytes.toString(StandardCharsets.US_ASCII).also { if (it.any { c -> c.code !in 0x20..0x7e }) throw IllegalArgumentException() }
    }
    private fun encodeNeverIndexed(headers: List<Header>): ByteArray {
        val output = java.io.ByteArrayOutputStream()
        headers.forEach { output.write(0x10); writeString(output, it.name); writeString(output, it.value) }
        return output.toByteArray()
    }
    private fun writeString(output: java.io.ByteArrayOutputStream, value: String) {
        val bytes = value.toByteArray(StandardCharsets.US_ASCII); var length = bytes.size
        if (length < 0x7f) output.write(length) else {
            output.write(0x7f); length -= 0x7f
            while (length >= 128) { output.write((length and 0x7f) or 0x80); length = length ushr 7 }
            output.write(length)
        }
        output.write(bytes)
    }
}

private fun tlsContext(material: TlsServerMaterial): SSLContext {
    val certificates = material.certificateChainDer().map { der ->
        CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream())
    }.toTypedArray()
    val leaf = certificates.first() as java.security.cert.X509Certificate
    val root = certificates.last() as java.security.cert.X509Certificate
    try { leaf.verify(root.publicKey); root.verify(root.publicKey) } catch (_: Exception) {
        throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
    }
    if (!leaf.publicKey.encoded.contentEquals(material.keyPair.public.encoded)) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
    val password = randomB64(32, SecureRandom()).toCharArray()
    val store = KeyStore.getInstance("PKCS12").apply {
        load(null, null); setKeyEntry("transport", material.keyPair.private, password, certificates)
    }
    val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }
    return SSLContext.getInstance("TLSv1.3").apply { init(managers.keyManagers, null, SecureRandom()) }
}
