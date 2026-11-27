package bg.openwallet.attestationprovider

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

private data class Header(val name: String, val value: String)
private data class RawRequest(val headers: List<Header>, val body: ByteArray, val completedAtNanos: Long) {
    fun value(name: String): String? = headers.filter { it.name == name }.singleOrNull()?.value
}
private data class WireResponse(val status: Int, val headers: List<Header>, val body: ByteArray, val timed: Boolean)
private class RequestWireFailure(
    val requestHeaders: List<Header>, val path: String?, val completedAtNanos: Long, val genericRefusal: Boolean = false,
) : RuntimeException()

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
) : AutoCloseable {
    private val server = tlsContext(tlsMaterial).serverSocketFactory.createServerSocket(port, 50, bindAddress) as SSLServerSocket
    private val running = AtomicBoolean(true)
    private val executor = Executors.newVirtualThreadPerTaskExecutor()
    private val permits = Semaphore(32)
    private val active = ConcurrentHashMap.newKeySet<Socket>()

    init {
        server.enabledProtocols = arrayOf("TLSv1.3")
        server.enabledCipherSuites = arrayOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384")
        server.sslParameters = server.sslParameters.apply { applicationProtocols = arrayOf("h2"); useCipherSuitesOrder = true }
    }

    private val acceptor = Thread.ofVirtual().name("svc-attest-h2-accept").start {
        while (running.get()) {
            val socket = try { server.accept() } catch (_: java.net.SocketException) { break }
            if (!permits.tryAcquire()) {
                closeSocket(socket)
                continue
            }
            active.add(socket)
            executor.execute {
                try {
                    handle(socket)
                } catch (_: IOException) {
                    // TLS or transport failure before a request could be attributed.
                } finally {
                    active.remove(socket)
                    permits.release()
                }
            }
        }
    }
    val localPort: Int get() = server.localPort

    override fun close() {
        if (!running.getAndSet(false)) return
        server.close()
        acceptor.join()
        active.forEach(::closeSocket)
        executor.close()
    }

    private fun closeSocket(socket: Socket) {
        try { socket.close() } catch (_: IOException) { }
    }

    private fun handle(socket: Socket) {
        socket.use { connection ->
            val tls = connection as SSLSocket
            tls.enabledProtocols = arrayOf("TLSv1.3")
            tls.enabledCipherSuites = arrayOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384")
            tls.sslParameters = tls.sslParameters.apply { applicationProtocols = arrayOf("h2"); useCipherSuitesOrder = true }
            tls.soTimeout = 5_000
            tls.startHandshake()
            val sni = (tls.session as? ExtendedSSLSession)?.requestedServerNames?.singleOrNull() as? SNIHostName
            if (tls.applicationProtocol != "h2" || sni?.asciiName != "attest.bg-open-wallet.test" || tls.session.protocol != "TLSv1.3") return
            connection.soTimeout = 35_000
            val input = BufferedInputStream(connection.getInputStream())
            val output = BufferedOutputStream(connection.getOutputStream())
            try {
                val request = readRequest(input, output)
                writeResponse(output, route(request), request.completedAtNanos)
            } catch (failure: RequestWireFailure) {
                val response = if (failure.genericRefusal) generic(404) else attributedFailure(failure.path, failure.requestHeaders)
                if (response != null) writeResponse(output, response, failure.completedAtNanos)
            } catch (_: Exception) {
                // An unframeable or unauthenticated message cannot be attributed; close without an oracle.
            } finally {
                try { writeFrame(output, 7, 0, 0, ByteBuffer.allocate(8).putInt(1).putInt(0).array()); output.flush() } catch (_: Exception) { }
                // This profile prohibits TLS session resumption across its fixed one-request connections.
                tls.session.invalidate()
            }
        }
    }

    private fun readRequest(input: BufferedInputStream, output: BufferedOutputStream): RawRequest {
        val preface = input.readNBytes(24)
        if (!preface.contentEquals("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))) throw EOFException()
        val settings = readFrame(input)
        if (settings.type != 4 || settings.stream != 0 || settings.flags != 0 || settings.payload.size % 6 != 0) throw EOFException()
        var tableZero = false
        settings.payload.asList().chunked(6).forEach { row ->
            val id = ((row[0].toInt() and 0xff) shl 8) or (row[1].toInt() and 0xff)
            val value = ByteBuffer.wrap(row.drop(2).toByteArray()).int
            if (id == 1) tableZero = value == 0
        }
        if (!tableZero) throw EOFException()
        writeFrame(output, 4, 0, 0, byteArrayOf(0, 1, 0, 0, 0, 0))
        writeFrame(output, 4, 1, 0, ByteArray(0)); output.flush()

        val headerFrame = readFrame(input)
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
        while (offset < declared) {
            val frame = try { readFrame(input) } catch (_: Exception) { throw RequestWireFailure(headers, path, System.nanoTime()) }
            if (frame.type != 0 || frame.stream != 1 || frame.payload.isEmpty() || frame.payload.size != minOf(16_384, declared - offset) ||
                (frame.flags and 1 != 0) != (offset + frame.payload.size == declared)) {
                throw RequestWireFailure(headers, path, System.nanoTime())
            }
            frame.payload.copyInto(body, offset); offset += frame.payload.size
        }
        return RawRequest(headers, body, System.nanoTime())
    }

    private fun validateHeaderShape(headers: List<Header>) {
        if (headers.map(Header::name).distinct().size != headers.size || headers.any { it.name != it.name.lowercase() } ||
            headers.take(4).map(Header::name) != listOf(":method", ":scheme", ":authority", ":path") ||
            headers.drop(4).any { it.name.startsWith(':') }) throw ProtocolFailure(FailureReason.WRONG_HEADER)
    }

    private fun route(request: RawRequest): WireResponse {
        val path = request.value(":path") ?: return generic(404)
        if (path == "/.well-known/openid-credential-issuer") {
            if (request.value(":method") != "GET" || request.value(":scheme") != "https" ||
                request.value(":authority") != "attest.bg-open-wallet.test" || request.body.isNotEmpty()) return generic(404)
            return WireResponse(200, listOf(Header("content-type", "application/json"), Header("cache-control", "public, max-age=900, must-revalidate")), service.metadata().bytes(), false)
        }
        if (path == java.net.URI(service.nonceEndpoint()).rawPath) return timedEndpoint(request, nonce = true)
        if (path == java.net.URI(service.credentialEndpoint()).rawPath) return timedEndpoint(request, nonce = false)
        return generic(404)
    }

    private fun timedEndpoint(request: RawRequest, nonce: Boolean): WireResponse = try {
        if (nonce) {
            requireHeaders(request, CanonicalAttestationProfile.nonceRequestHeaders, CanonicalAttestationProfile.nonceRequestBytes)
            padded(200, service.nonce(ExactBytes(request.body)), CanonicalAttestationProfile.nonceResponseBytes)
        } else {
            requireHeaders(request, CanonicalAttestationProfile.credentialRequestHeaders, CanonicalAttestationProfile.credentialRequestBytes)
            val authorization = request.value("authorization") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            if (!authorization.startsWith("DPoP ") || authorization.length <= 5) throw ProtocolFailure(FailureReason.WRONG_HEADER)
            val dpop = request.value("dpop") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            val result = service.credential(CredentialRequest(service.runId(), service.credentialEndpoint(), authorization.substring(5), dpop, ExactBytes(request.body)))
            padded(200, result.response, CanonicalAttestationProfile.credentialResponseBytes)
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

    private fun writeResponse(output: BufferedOutputStream, response: WireResponse, completedAt: Long) {
        if (response.timed) {
            val elapsed = System.nanoTime() - completedAt
            if (elapsed > CanonicalAttestationProfile.releaseMaximumMillis * 1_000_000) throw ReleaseDeadlineExceeded()
            val target = CanonicalAttestationProfile.releaseMinimumMillis * 1_000_000
            val remaining = target - elapsed
            if (remaining > 0) Thread.sleep(remaining / 1_000_000, (remaining % 1_000_000).toInt())
            if (System.nanoTime() - completedAt > CanonicalAttestationProfile.releaseMaximumMillis * 1_000_000) {
                throw ReleaseDeadlineExceeded()
            }
        }
        val headers = listOf(Header(":status", response.status.toString())) + response.headers
        writeFrame(output, 1, 4, 1, encodeNeverIndexed(headers))
        var offset = 0
        if (response.body.isEmpty()) writeFrame(output, 0, 1, 1, ByteArray(0))
        while (offset < response.body.size) {
            val count = minOf(16_384, response.body.size - offset)
            writeFrame(output, 0, if (offset + count == response.body.size) 1 else 0, 1, response.body.copyOfRange(offset, offset + count))
            offset += count
        }
        output.flush()
    }

    private class ReleaseDeadlineExceeded : RuntimeException()

    private data class Frame(val type: Int, val flags: Int, val stream: Int, val payload: ByteArray)
    private fun readFrame(input: BufferedInputStream): Frame {
        val header = input.readNBytes(9); if (header.size != 9) throw EOFException()
        val length = ((header[0].toInt() and 0xff) shl 16) or ((header[1].toInt() and 0xff) shl 8) or (header[2].toInt() and 0xff)
        if (length > 16_384) throw EOFException()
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
