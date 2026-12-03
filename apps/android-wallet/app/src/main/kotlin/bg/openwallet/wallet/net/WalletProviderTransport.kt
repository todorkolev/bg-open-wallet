package bg.openwallet.wallet.net

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.FilterInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Writes only the provider's permitted HTTP/1.1 request headers. Each exchange owns its socket. */
internal class WalletProviderTransport(
    base: URI,
    private val userAgent: String,
    private val tlsFactory: () -> SSLSocketFactory?,
) {
    private val base = base.withoutDefaultHttpsPort()

    data class Response(val status: Int, val body: ByteArray) {
        fun requireSuccess() {
            if (status != 200) throw LiveRefusal(when (status) {
                429, in 500..599 -> LiveIssue.SERVICE_UNAVAILABLE
                else -> LiveIssue.REQUEST_REFUSED
            })
        }
    }

    suspend fun exchange(
        path: String, payload: ByteArray? = null, bearer: CharArray? = null, maxResponseBytes: Int = MAX_BODY_BYTES,
    ): Response = try {
        withContext(Dispatchers.IO) {
            require(maxResponseBytes >= 0)
            require(path.matches(Regex("(/[a-zA-Z0-9_-]+){1,8}")))
            require(userAgent.isNotEmpty() && userAgent.all { it in ' '..'~' })
            val maxRequestBytes = if (path == LiveWalletCredentialAuthorization.KEY_ATTESTATION_PATH) MAX_HOLDER_EVIDENCE_BYTES else MAX_BODY_BYTES
            require(payload == null || payload.size <= maxRequestBytes)
            val secure = base.scheme == "https"
            val port = if (base.port != -1) base.port else if (secure) 443 else 80
            Socket(Proxy.NO_PROXY).use { connection ->
                connection.connect(InetSocketAddress(base.host, port), 4_000)
                connection.soTimeout = 5_000
                if (secure) {
                    val factory = tlsFactory() ?: SSLSocketFactory.getDefault() as SSLSocketFactory
                    (factory.createSocket(connection, base.host, port, true) as SSLSocket).use { socket ->
                        socket.sslParameters = socket.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                        socket.startHandshake()
                        socket.exchange(path, payload, bearer, maxResponseBytes)
                    }
                } else connection.exchange(path, payload, bearer, maxResponseBytes)
            }
        }
    } catch (_: SSLException) {
        throw LiveRefusal(LiveIssue.TLS_REJECTED)
    } catch (_: IOException) {
        throw LiveRefusal(LiveIssue.UNREACHABLE)
    } finally {
        payload?.fill(0)
        bearer?.fill('\u0000')
    }

    private fun Socket.exchange(
        path: String, payload: ByteArray?, bearer: CharArray?, maxResponseBytes: Int,
    ): Response {
        val headers = requestHeaders(path, payload?.size)
        val output = getOutputStream()
        output.write(headers.toByteArray(Charsets.US_ASCII))
        if (bearer != null) {
            // Keep the bearer out of immutable header strings.
            val wire = BEARER_PREFIX.copyOf(BEARER_PREFIX.size + bearer.size + CRLF.size)
            bearer.forEachIndexed { index, character -> wire[BEARER_PREFIX.size + index] = character.code.toByte() }
            CRLF.copyInto(wire, BEARER_PREFIX.size + bearer.size)
            try {
                output.write(wire)
            } finally {
                wire.fill(0)
            }
        }
        output.write(CRLF)
        if (payload != null) output.write(payload)
        output.flush()
        return readResponse(requireJson = payload != null, maxResponseBytes = maxResponseBytes)
    }

    internal fun requestHeaders(path: String, payloadSize: Int?): String {
        val method = if (payloadSize == null) "GET" else "POST"
        return buildString {
            append("$method ${base.rawPath}$path HTTP/1.1\r\n")
            append("Host: ${base.rawAuthority}\r\n")
            append("User-Agent: $userAgent\r\n")
            append("Accept: application/json\r\n")
            append("Accept-Encoding: identity\r\n")
            if (payloadSize != null) {
                append("Content-Type: application/json\r\n")
                append("Content-Length: $payloadSize\r\n")
            }
        }
    }

    private fun Socket.readResponse(requireJson: Boolean, maxResponseBytes: Int): Response {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        val timed = object : FilterInputStream(getInputStream()) {
            override fun read(): Int {
                requireTime()
                return super.read()
            }

            override fun read(bytes: ByteArray, offset: Int, length: Int): Int {
                requireTime()
                return super.read(bytes, offset, length)
            }

            private fun requireTime() {
                val millis = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
                if (millis <= 0) throw IOException("Provider response timed out")
                soTimeout = millis.coerceAtMost(5_000).toInt()
            }
        }
        val input = object : BufferedInputStream(timed) {
            fun clear() { buf.fill(0) }
        }
        return try {
            input.response(requireJson, maxResponseBytes)
        } finally {
            input.clear()
        }
    }

    private fun BufferedInputStream.response(requireJson: Boolean, maxResponseBytes: Int): Response {
        val status = STATUS.matchEntire(line())?.groupValues?.get(1)?.toInt()
            ?: malformed()
        // Activation rejection responses carry a JSON error code/error body (including 409 ambiguous commit).
        if (status !in setOf(200, 400, 401, 403, 409, 410, 422)) return Response(status, byteArrayOf())
        val headers = mutableMapOf<String, MutableList<String>>()
        repeat(64) {
            val line = line()
            if (line.isEmpty()) {
                val body = if (status == 200) readBody(headers, requireJson, maxResponseBytes)
                    else runCatching { readBody(headers, requireJson = false, maxResponseBytes = minOf(MAX_BODY_BYTES, maxResponseBytes)) }.getOrDefault(byteArrayOf())
                return Response(status, body)
            }
            val name = line.substringBefore(':')
            if (name == line || !HEADER_NAME.matches(name)) malformed()
            headers.getOrPut(name.lowercase(Locale.ROOT), ::mutableListOf).add(line.substringAfter(':').trim())
        }
        malformed()
    }

    private fun BufferedInputStream.readBody(
        headers: Map<String, List<String>>, requireJson: Boolean, maxResponseBytes: Int,
    ): ByteArray {
        fun header(name: String) = headers[name]?.let { it.singleOrNull() ?: malformed() }
        val type = header("content-type")?.substringBefore(';')?.trim()
        if (requireJson && !type.equals("application/json", ignoreCase = true)) malformed()
        if (header("content-encoding")?.equals("identity", ignoreCase = true) == false) malformed()
        val length = header("content-length")
        val transfer = header("transfer-encoding")
        if (transfer != null) {
            if (length != null || !transfer.equals("chunked", ignoreCase = true)) malformed()
            return readChunks(maxResponseBytes)
        }
        // The provider frames successful responses with Content-Length or chunked transfer encoding.
        val size = length?.takeIf { it.matches(DECIMAL) }?.toIntOrNull()?.takeIf { it in 0..maxResponseBytes }
            ?: malformed()
        return exactBytes(size)
    }

    private fun BufferedInputStream.readChunks(maxResponseBytes: Int): ByteArray {
        // A single bounded work buffer lets us erase partial responses as well as complete ones.
        val body = ByteArray(maxResponseBytes)
        try {
            var used = 0
            while (true) {
                val size = line().substringBefore(';').takeIf { it.matches(HEX) }?.toIntOrNull(16)
                    ?.takeIf { it in 0..maxResponseBytes - used } ?: malformed()
                if (size == 0) {
                    repeat(64) { if (line().isEmpty()) return body.copyOf(used) }
                    malformed()
                }
                readExactly(body, used, size)
                used += size
                if (line().isNotEmpty()) malformed()
            }
        } finally {
            body.fill(0)
        }
    }

    private fun BufferedInputStream.exactBytes(size: Int): ByteArray {
        val body = ByteArray(size)
        try {
            readExactly(body, 0, size)
            return body
        } catch (failure: Exception) {
            body.fill(0)
            throw failure
        }
    }

    private fun BufferedInputStream.readExactly(bytes: ByteArray, offset: Int, size: Int) {
        var position = offset
        while (position < offset + size) {
            val count = read(bytes, position, offset + size - position)
            if (count < 0) throw EOFException()
            position += count
        }
    }

    private fun BufferedInputStream.line(): String {
        val line = ByteArrayOutputStream()
        repeat(8192) {
            when (val byte = read()) {
                -1 -> throw EOFException()
                13 -> {
                    if (read() != 10) malformed()
                    return line.toString(Charsets.US_ASCII.name())
                }
                10 -> malformed()
                else -> line.write(byte)
            }
        }
        malformed()
    }

    companion object {
        const val MAX_BODY_BYTES = 65_536
        private const val MAX_HOLDER_EVIDENCE_BYTES = 6 * 1024 * 1024
        private val CRLF = byteArrayOf(13, 10)
        private val BEARER_PREFIX = "Authorization: Bearer ".toByteArray(Charsets.US_ASCII)
        private val STATUS = Regex("HTTP/1\\.[01] ([1-5][0-9]{2})(?: [^\\r\\n]*)?")
        private val HEADER_NAME = Regex("[A-Za-z0-9-]+")
        private val HEX = Regex("[0-9A-Fa-f]{1,8}")
        private val DECIMAL = Regex("[0-9]+")

        private fun malformed(): Nothing = throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    }
}
