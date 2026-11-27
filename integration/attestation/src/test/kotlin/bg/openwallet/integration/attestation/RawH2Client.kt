package bg.openwallet.integration.attestation

import java.io.FilterInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Duration
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

internal data class H2Result(
    val status: Int,
    val responseHeaders: List<Pair<String, String>>,
    val body: ByteArray,
    val requestDataFrames: List<Int>,
    val responseDataFrames: List<Int>,
    val releaseElapsedMillis: Long,
    val endToEndElapsedNanos: Long,
    val tlsProtocol: String,
    val alpn: String,
)

/** A deliberately re-authored single-stream client for the production canonical H2 ingress. */
internal class RawH2Client(
    private val port: Int,
    trustRoot: X509Certificate,
    private val tlsProtocols: Array<String> = arrayOf("TLSv1.3"),
    private val applicationProtocols: Array<String> = arrayOf("h2"),
    private val exchangeTimeout: Duration = Duration.ofSeconds(30),
) {
    private val context: SSLContext

    init {
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("transport-root", trustRoot)
        }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        context = SSLContext.getInstance("TLSv1.3").apply { init(null, trust.trustManagers, SecureRandom()) }
    }

    fun exchange(
        headers: List<Pair<String, String>>,
        body: ByteArray,
        requestFrameSize: Int = 16_384,
    ): H2Result {
        val startedAt = System.nanoTime()
        Socket().use { raw ->
            ExchangeBudget(raw, startedAt, exchangeTimeout).use { budget ->
                try {
                    raw.connect(InetSocketAddress("127.0.0.1", port), budget.remainingMillis())
                    return exchangeConnected(raw, budget, headers, body, requestFrameSize)
                } catch (failure: IOException) {
                    budget.elapsedAt(System.nanoTime())
                    throw failure
                }
            }
        }
    }

    private fun exchangeConnected(
        raw: Socket,
        budget: ExchangeBudget,
        headers: List<Pair<String, String>>,
        body: ByteArray,
        requestFrameSize: Int,
    ): H2Result {
        val socket = context.socketFactory.createSocket(raw, "attest.bg-open-wallet.test", port, true) as SSLSocket
        socket.enabledProtocols = tlsProtocols
        socket.enabledCipherSuites = if ("TLSv1.2" in tlsProtocols) {
            arrayOf("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
        } else {
            arrayOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384")
        }
        socket.sslParameters = socket.sslParameters.apply {
            endpointIdentificationAlgorithm = "HTTPS"
            applicationProtocols = this@RawH2Client.applicationProtocols
        }
        socket.soTimeout = budget.remainingMillis()
        socket.startHandshake()
        socket.tcpNoDelay = true
        val output = socket.getOutputStream().buffered()
        val input = budget.timedInput(socket).buffered()
        output.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
        val frameBytes = 16_384
        val connectionCredit = 4 * frameBytes
        writeFrame(output, 4, 0, 0, ByteBuffer.allocate(12).putShort(1).putInt(0)
            .putShort(4).putInt(0).array())
        output.flush()

        var requestStreamWindow = 65_535
        var requestConnectionWindow = 65_535
        while (true) {
            val frame = readFrame(input)
            if (frame.type == 4 && frame.flags == 1) break
            when (frame.type) {
                4 -> {
                    check(frame.stream == 0 && frame.flags == 0 && frame.payload.size % 6 == 0)
                    val settings = ByteBuffer.wrap(frame.payload)
                    while (settings.hasRemaining()) {
                        val id = settings.short.toInt() and 0xffff
                        val value = settings.int
                        if (id == 4) requestStreamWindow = value
                    }
                    writeFrame(output, 4, 1, 0, ByteArray(0))
                }
                8 -> {
                    check(frame.stream == 0)
                    requestConnectionWindow += ByteBuffer.wrap(frame.payload).int
                }
                else -> error("Unexpected server preface frame ${frame.type}")
            }
        }

        writeWindowUpdate(output, 0, connectionCredit - 65_535)
        val ping = ByteBuffer.allocate(8).putLong(1).array()
        writeFrame(output, 6, 0, 0, ping)
        var releaseStarted = System.nanoTime()
        writeFrame(output, 1, if (body.isEmpty()) 5 else 4, 1, encodeHeaders(headers))
        val requestFrames = mutableListOf<Int>()
        var offset = 0
        while (offset < body.size) {
            val count = minOf(requestFrameSize, body.size - offset)
            check(count <= requestStreamWindow && count <= requestConnectionWindow) {
                "Server did not grant enough stream and connection credit for the canonical request"
            }
            requestStreamWindow -= count
            requestConnectionWindow -= count
            requestFrames += count
            val last = offset + count == body.size
            if (last) releaseStarted = System.nanoTime()
            writeFrame(output, 0, if (last) 1 else 0, 1, body.copyOfRange(offset, offset + count))
            offset += count
        }
        output.flush()
        expectPingAck(input, ping)
        val headerFrame = readFrame(input)
        val releaseElapsedMillis = (System.nanoTime() - releaseStarted) / 1_000_000
        check(headerFrame.type == 1 && headerFrame.stream == 1) {
            "Expected response HEADERS on stream 1, got frame type ${headerFrame.type} on stream ${headerFrame.stream}"
        }
        val responseHeaders = decodeHeaders(headerFrame.payload)
        val status = responseHeaders.first { it.first == ":status" }.second.toInt()
        val data = java.io.ByteArrayOutputStream()
        val responseFrames = mutableListOf<Int>()
        var initialWindowAcknowledged = false
        var responseStreamWindow = 0
        var responseConnectionWindow = connectionCredit
        writeFrame(output, 4, 0, 0, ByteBuffer.allocate(6).putShort(4).putInt(frameBytes).array())
        output.flush()
        var finished: Long
        while (true) {
            val frame = readFrame(input)
            if (frame.type == 4) {
                check(!initialWindowAcknowledged && frame.flags == 1 && frame.stream == 0 && frame.payload.isEmpty())
                initialWindowAcknowledged = true
                responseStreamWindow = frameBytes
                continue
            }
            check(frame.type == 0 && frame.stream == 1) { "Response ended without final DATA" }
            val count = frame.payload.size
            check(count <= frameBytes && count <= responseStreamWindow && count <= responseConnectionWindow) {
                "Server exceeded the peer's HTTP/2 flow-control window"
            }
            responseStreamWindow -= count
            responseConnectionWindow -= count
            responseFrames += count
            data.write(frame.payload)
            if (frame.flags and 1 != 0) {
                finished = System.nanoTime()
                break
            }
            if (responseFrames.size == 1) {
                // With only stream credit exhausted, the next frame must be a PING ACK.
                pingBarrier(input, output, 2)
            }
            writeWindowUpdate(output, 1, count)
            responseStreamWindow += count
            if (responseConnectionWindow == 0) {
                if (responseFrames.size == 4) {
                    // Stream credit is available again. Connection credit alone must stop DATA.
                    pingBarrier(input, output, 3)
                }
                writeWindowUpdate(output, 0, connectionCredit)
                responseConnectionWindow = connectionCredit
            }
            output.flush()
        }
        return H2Result(
            status, responseHeaders, data.toByteArray(), requestFrames, responseFrames,
            releaseElapsedMillis, budget.elapsedAt(finished), socket.session.protocol, socket.applicationProtocol,
        )
    }

    private class ExchangeBudget(raw: Socket, private val startedAt: Long, timeout: Duration) : AutoCloseable {
        private val limit = timeout.toNanos()
        // Close the underlying TCP socket to interrupt blocked TLS reads and writes.
        private val watchdog = deadlines.schedule({ raw.close() }, limit - (System.nanoTime() - startedAt), TimeUnit.NANOSECONDS)

        fun elapsedAt(now: Long): Long {
            val elapsed = now - startedAt
            if (elapsed >= limit) throw SocketTimeoutException("HTTP/2 end-to-end exchange deadline exceeded")
            return elapsed
        }

        fun remainingMillis(): Int =
            (TimeUnit.NANOSECONDS.toMillis(limit - elapsedAt(System.nanoTime())) + 1).toInt()

        fun timedInput(socket: SSLSocket) = object : FilterInputStream(socket.getInputStream()) {
            override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
                socket.soTimeout = remainingMillis()
                return super.read(bytes, offset, length)
            }

            override fun read(): Int {
                socket.soTimeout = remainingMillis()
                return super.read()
            }
        }

        override fun close() { watchdog.cancel(false) }
    }

    private companion object {
        val deadlines = ScheduledThreadPoolExecutor(1) { task ->
            Thread(task, "attestation-e2e-deadlines").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
    }

    private data class Frame(val type: Int, val flags: Int, val stream: Int, val payload: ByteArray)

    private fun readFrame(input: java.io.InputStream): Frame {
        val header = input.readNBytes(9)
        check(header.size == 9)
        val length = ((header[0].toInt() and 255) shl 16) or
            ((header[1].toInt() and 255) shl 8) or (header[2].toInt() and 255)
        return Frame(
            header[3].toInt() and 255,
            header[4].toInt() and 255,
            ByteBuffer.wrap(header, 5, 4).int and 0x7fffffff,
            input.readNBytes(length).also { check(it.size == length) },
        )
    }

    private fun pingBarrier(input: java.io.InputStream, output: java.io.OutputStream, id: Long) {
        val ping = ByteBuffer.allocate(8).putLong(id).array()
        writeFrame(output, 6, 0, 0, ping)
        output.flush()
        expectPingAck(input, ping)
    }

    private fun expectPingAck(input: java.io.InputStream, ping: ByteArray) {
        val ack = readFrame(input)
        check(ack.type == 6 && ack.flags == 1 && ack.stream == 0 && ack.payload.contentEquals(ping)) {
            "Expected PING ACK before any DATA that requires further window credit"
        }
    }

    private fun writeWindowUpdate(output: java.io.OutputStream, stream: Int, increment: Int) =
        writeFrame(output, 8, 0, stream, ByteBuffer.allocate(4).putInt(increment).array())

    private fun writeFrame(
        output: java.io.OutputStream,
        type: Int,
        flags: Int,
        stream: Int,
        payload: ByteArray,
    ) {
        output.write(byteArrayOf(
            (payload.size ushr 16).toByte(), (payload.size ushr 8).toByte(), payload.size.toByte(),
            type.toByte(), flags.toByte(),
        ))
        output.write(ByteBuffer.allocate(4).putInt(stream).array())
        output.write(payload)
    }

    private fun encodeHeaders(headers: List<Pair<String, String>>): ByteArray =
        java.io.ByteArrayOutputStream().also { out ->
            headers.forEach { (name, value) ->
                out.write(0x10)
                writeString(out, name)
                writeString(out, value)
            }
        }.toByteArray()

    private fun decodeHeaders(bytes: ByteArray): List<Pair<String, String>> {
        val buffer = ByteBuffer.wrap(bytes)
        val result = mutableListOf<Pair<String, String>>()
        while (buffer.hasRemaining()) {
            check((buffer.get().toInt() and 255) == 0x10)
            result += readString(buffer) to readString(buffer)
        }
        return result
    }

    private fun writeString(out: java.io.ByteArrayOutputStream, value: String) {
        val bytes = value.toByteArray(StandardCharsets.US_ASCII)
        var size = bytes.size
        if (size < 127) {
            out.write(size)
        } else {
            out.write(127)
            size -= 127
            while (size >= 128) {
                out.write((size and 127) or 128)
                size = size ushr 7
            }
            out.write(size)
        }
        out.write(bytes)
    }

    private fun readString(buffer: ByteBuffer): String {
        val first = buffer.get().toInt() and 255
        check(first and 128 == 0)
        var size = first and 127
        if (size == 127) {
            var shift = 0
            while (true) {
                val next = buffer.get().toInt() and 255
                size += (next and 127) shl shift
                if (next and 128 == 0) break
                shift += 7
            }
        }
        return ByteArray(size).also(buffer::get).toString(StandardCharsets.US_ASCII)
    }
}

internal fun nonceHeaders(runId: String) = listOf(
    ":method" to "POST", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test",
    ":path" to "/openid4vci/$runId/nonce", "content-encoding" to "bgow-pad-v1",
    "accept-encoding" to "bgow-pad-v1", "content-length" to Canon.nonceRequestBytes.toString(),
    "cache-control" to "no-store",
)

internal fun credentialHeaders(runId: String, accessToken: String, dpop: String) = listOf(
    ":method" to "POST", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test",
    ":path" to "/openid4vci/$runId/credential", "authorization" to "DPoP $accessToken", "dpop" to dpop,
    "content-type" to "application/json", "content-encoding" to "bgow-pad-v1",
    "accept-encoding" to "bgow-pad-v1", "content-length" to Canon.credentialRequestBytes.toString(),
    "cache-control" to "no-store",
)
