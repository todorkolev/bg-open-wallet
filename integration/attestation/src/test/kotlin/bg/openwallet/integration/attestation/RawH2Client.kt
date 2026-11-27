package bg.openwallet.integration.attestation

import java.net.Socket
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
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
    val tlsProtocol: String,
    val alpn: String,
)

/** A deliberately re-authored single-stream client for the production canonical H2 ingress. */
internal class RawH2Client(
    private val port: Int,
    trustRoot: X509Certificate,
    private val tlsProtocols: Array<String> = arrayOf("TLSv1.3"),
    private val applicationProtocols: Array<String> = arrayOf("h2"),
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
        Socket("127.0.0.1", port).use { raw ->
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
            socket.startHandshake()
            socket.soTimeout = 35_000
            val output = socket.getOutputStream().buffered()
            val input = socket.getInputStream().buffered()
            output.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            writeFrame(output, 4, 0, 0, ByteBuffer.allocate(12).putShort(1.toShort()).putInt(0)
                .putShort(4.toShort()).putInt(-1).array())
            writeFrame(output, 1, if (body.isEmpty()) 5 else 4, 1, encodeHeaders(headers))
            val requestFrames = mutableListOf<Int>()
            var offset = 0
            while (offset < body.size) {
                val count = minOf(requestFrameSize, body.size - offset)
                requestFrames += count
                writeFrame(output, 0, if (offset + count == body.size) 1 else 0, 1,
                    body.copyOfRange(offset, offset + count))
                offset += count
            }
            val started = System.nanoTime()
            output.flush()
            readFrame(input)
            readFrame(input)
            val headerFrame = readFrame(input)
            val releaseElapsedMillis = (System.nanoTime() - started) / 1_000_000
            check(headerFrame.type == 1 && headerFrame.stream == 1) {
                "Expected response HEADERS on stream 1, got frame type ${headerFrame.type} on stream ${headerFrame.stream}"
            }
            val responseHeaders = decodeHeaders(headerFrame.payload)
            val status = responseHeaders.first { it.first == ":status" }.second.toInt()
            val data = java.io.ByteArrayOutputStream()
            val responseFrames = mutableListOf<Int>()
            while (true) {
                val frame = readFrame(input)
                if (frame.type == 7) break
                if (frame.type == 0 && frame.stream == 1) {
                    responseFrames += frame.payload.size
                    data.write(frame.payload)
                    if (frame.flags and 1 != 0) break
                }
            }
            return H2Result(
                status, responseHeaders, data.toByteArray(), requestFrames, responseFrames,
                releaseElapsedMillis, socket.session.protocol, socket.applicationProtocol,
            )
        }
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
            input.readNBytes(length),
        )
    }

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
