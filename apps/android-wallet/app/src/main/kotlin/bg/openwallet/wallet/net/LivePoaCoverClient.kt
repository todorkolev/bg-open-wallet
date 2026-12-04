package bg.openwallet.wallet.net

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.ByteBuffer
import java.util.Locale
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible

/** A fresh TLS 1.3 connection carrying one fixed-size HTTP/2 stream. */
internal class LivePoaCoverClient(
    val issuer: URI,
    private val policy: LiveTransportPolicy,
    private val settings: LiveSettings,
) {
    suspend fun exchange(destination: URI, headers: Map<String, String>, body: ByteArray, responseSize: Int): PoaCoverResponse =
        runInterruptible(Dispatchers.IO) {
            require(destination.scheme == "https" && destination.host != null &&
                destination.rawUserInfo == null && destination.rawQuery == null && destination.rawFragment == null &&
                policy.admits(destination, destination.host))
            require(body.size in setOf(16_384, 32_768, 65_536) && responseSize in 16_384..1_048_576)
            val port = destination.port.takeUnless { it == -1 } ?: 443
            val factory = policy.socketFactory(settings) ?: SSLSocketFactory.getDefault() as SSLSocketFactory
            Socket().use { raw ->
                val deadline = timeouts.schedule({ raw.close() }, 30, TimeUnit.SECONDS)
                try {
                    raw.connect(InetSocketAddress(destination.host, port), 5_000)
                    (factory.createSocket(raw, destination.host, port, true) as SSLSocket).use { tls ->
                        tls.soTimeout = 30_000
                        tls.sslParameters = tls.sslParameters.apply {
                            protocols = arrayOf("TLSv1.3")
                            applicationProtocols = arrayOf("h2")
                            endpointIdentificationAlgorithm = "HTTPS"
                        }
                        tls.startHandshake()
                        require(tls.applicationProtocol == "h2" && tls.session.protocol == "TLSv1.3")
                        val request = listOf(":method" to "POST", ":scheme" to "https", ":authority" to destination.rawAuthority,
                            ":path" to destination.rawPath) + headers.entries.map { it.key.lowercase(Locale.ROOT) to it.value }
                        exchangeFrames(DataInputStream(tls.inputStream.buffered()), DataOutputStream(tls.outputStream.buffered()),
                            destination.rawPath, request, body, responseSize)
                    }
                } finally {
                    deadline.cancel(false)
                }
            }
        }

    private companion object {
        const val FRAME_BYTES = 16_384
        val timeouts = ScheduledThreadPoolExecutor(1) { work ->
            Thread(work, "poa-transport-deadline").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
    }
}

private data class CoverFrame(val type: Int, val flags: Int, val stream: Int, val bytes: ByteArray)

private fun exchangeFrames(
    input: DataInputStream, output: DataOutputStream, requestPath: String,
    headers: List<Pair<String, String>>, body: ByteArray, responseSize: Int,
): PoaCoverResponse {
    output.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII))
    output.frame(4, 0, 0, ByteBuffer.allocate(12).putShort(1).putInt(0).putShort(4).putInt(responseSize).array())
    output.frame(8, 0, 0, ByteBuffer.allocate(4).putInt(maxOf(1, responseSize - 65_535)).array())
    output.flush()
    var streamWindow = 65_535
    var connectionWindow = 65_535
    fun control(frame: CoverFrame) {
        when (frame.type) {
            4 -> {
                require(frame.stream == 0 && frame.flags in 0..1)
                if (frame.flags == 0) {
                    require(frame.bytes.size % 6 == 0)
                    val settings = ByteBuffer.wrap(frame.bytes)
                    while (settings.hasRemaining()) {
                        val id = settings.short.toInt()
                        val value = settings.int
                        if (id == 4) streamWindow = value.also { require(it >= 0) }
                    }
                    output.frame(4, 1, 0, byteArrayOf())
                } else require(frame.bytes.isEmpty())
            }
            8 -> {
                require(frame.stream in 0..1 && frame.bytes.size == 4)
                val increment = ByteBuffer.wrap(frame.bytes).int and Int.MAX_VALUE
                require(increment > 0)
                if (frame.stream == 0) connectionWindow = Math.addExact(connectionWindow, increment)
                else streamWindow = Math.addExact(streamWindow, increment)
            }
            6 -> {
                require(frame.stream == 0 && frame.bytes.size == 8)
                if (frame.flags == 0) output.frame(6, 1, 0, frame.bytes)
            }
            else -> throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        }
        output.flush()
    }
    val first = input.frame()
    require(first.type == 4 && first.flags == 0)
    control(first)
    val headerBlock = ByteArrayOutputStream().apply {
        headers.forEach { (name, value) ->
            write(0x10)
            ascii(name)
            ascii(value)
        }
    }.toByteArray()
    for (offset in headerBlock.indices step 16_384) {
        val end = minOf(headerBlock.size, offset + 16_384)
        output.frame(if (offset == 0) 1 else 9, if (end == headerBlock.size) 4 else 0, 1, headerBlock.copyOfRange(offset, end))
    }
    output.flush()
    for (offset in body.indices step 16_384) {
        val end = minOf(body.size, offset + 16_384)
        val count = end - offset
        while (count > streamWindow || count > connectionWindow) control(input.frame())
        streamWindow -= count
        connectionWindow -= count
        val chunk = body.copyOfRange(offset, end)
        try { output.frame(0, if (end == body.size) 1 else 0, 1, chunk) } finally { chunk.fill(0) }
        output.flush()
    }
    headerBlock.fill(0)

    var responseFrame = input.frame()
    while (responseFrame.type != 1) {
        control(responseFrame)
        responseFrame = input.frame()
    }
    require(responseFrame.stream == 1 && responseFrame.flags and 4 != 0 && responseFrame.flags and 0x29 == 0)
    val responseHeaders = linkedMapOf<String, String>()
    val responseOrder = mutableListOf<String>()
    val encoded = ByteBuffer.wrap(responseFrame.bytes)
    while (encoded.hasRemaining()) {
        require(encoded.get().toInt() == 0x10)
        val name = encoded.ascii()
        require(responseHeaders.put(name, encoded.ascii()) == null)
        responseOrder.add(name)
    }
    val status = responseHeaders[":status"]?.toIntOrNull() ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    PoaCoverProfile.verifyResponseHeaders(requestPath, status, responseOrder, responseHeaders, responseSize)
    val response = ByteArray(responseSize)
    try {
        var offset = 0
        while (offset < responseSize) {
            val frame = input.frame()
            if (frame.type != 0) {
                control(frame)
                continue
            }
            val count = minOf(16_384, responseSize - offset)
            require(frame.stream == 1 && frame.bytes.size == count)
            offset += count
            require(frame.flags == if (offset == responseSize) 1 else 0)
            frame.bytes.copyInto(response, offset - count)
            frame.bytes.fill(0)
        }
        return PoaCoverResponse(
            status = status,
            mediaType = responseHeaders.getValue("content-type"),
            contentEncoding = responseHeaders.getValue("content-encoding"),
            body = response,
            headers = responseHeaders,
        )
    } catch (failure: Throwable) {
        response.fill(0)
        throw failure
    }
}

/**
 * The bgow-pad-v1 cover profile in one place: the request header order every PoA leg sends and the
 * exact response header set and order the cover client accepts.
 */
internal object PoaCoverProfile {
    const val ENCODING = "bgow-pad-v1"
    private val RESPONSE_HEADERS = listOf(":status", "content-type", "content-encoding", "content-length", "cache-control")

    /** Leg-specific headers (authorization, DPoP, client attestation) first, then the fixed cover headers. */
    fun requestHeaders(legHeaders: Map<String, String>, contentType: String?, contentLength: Int): Map<String, String> =
        LinkedHashMap(legHeaders).apply {
            contentType?.let { put("Content-Type", it) }
            put("Content-Encoding", ENCODING)
            put("Accept-Encoding", ENCODING)
            put("Content-Length", contentLength.toString())
            put("Cache-Control", "no-store")
        }

    fun verifyResponseHeaders(requestPath: String, status: Int, headerOrder: List<String>, headers: Map<String, String>, responseSize: Int) {
        val isTokenRefresh = requestPath.endsWith("/token")
        val expected = if (isTokenRefresh) RESPONSE_HEADERS + "pragma" else RESPONSE_HEADERS
        val challengeAllowed = status == 401 && (isTokenRefresh || requestPath.endsWith("/credential"))
        require(headerOrder == expected || (challengeAllowed && headerOrder == expected + "www-authenticate")) {
            "Cover response headers do not match exact profile set and order"
        }
        require(headers["content-encoding"] == ENCODING) { "Unexpected cover content-encoding" }
        require(headers["content-length"] == responseSize.toString()) { "Unexpected cover content-length" }
        require(headers["cache-control"] == "no-store") { "Unexpected cover cache-control" }
        if (isTokenRefresh) require(headers["pragma"] == "no-cache") { "Token refresh response requires pragma: no-cache" }
    }
}

private fun DataInputStream.frame(): CoverFrame {
    val size = (readUnsignedByte() shl 16) or (readUnsignedByte() shl 8) or readUnsignedByte()
    require(size <= 16_384)
    return CoverFrame(readUnsignedByte(), readUnsignedByte(), readInt() and Int.MAX_VALUE, ByteArray(size).also(::readFully))
}

private fun DataOutputStream.frame(type: Int, flags: Int, stream: Int, bytes: ByteArray) {
    writeByte(bytes.size ushr 16)
    writeShort(bytes.size)
    writeByte(type)
    writeByte(flags)
    writeInt(stream)
    write(bytes)
}

private fun ByteArrayOutputStream.ascii(value: String) {
    require(value.all { it in ' '..'~' })
    var length = value.length
    if (length >= 127) {
        write(127)
        length -= 127
        while (length >= 128) {
            write((length and 127) or 128)
            length = length ushr 7
        }
    }
    write(length)
    write(value.toByteArray(Charsets.US_ASCII))
}

private fun ByteBuffer.ascii(): String {
    val first = get().toInt() and 255
    require(first < 128)
    var length = first
    if (length == 127) {
        for (shift in 0..14 step 7) {
            val next = get().toInt() and 255
            length += (next and 127) shl shift
            if (next < 128) break
            require(shift < 14)
        }
    }
    require(length <= remaining())
    return ByteArray(length).also(::get).toString(Charsets.US_ASCII)
}
