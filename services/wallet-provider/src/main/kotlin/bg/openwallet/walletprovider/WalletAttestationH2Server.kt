package bg.openwallet.walletprovider

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

internal const val ENV_WP_PUBLIC_H2_ENABLED = "BGOW_WP_PUBLIC_H2_ENABLED"
internal const val ENV_WP_PUBLIC_H2_PORT = "BGOW_WP_PUBLIC_H2_PORT"
internal const val ENV_WP_PUBLIC_H2_BIND_HOST = "BGOW_WP_PUBLIC_H2_BIND_HOST"
internal const val ENV_WP_PUBLIC_H2_TLS_CERT_FILE = "BGOW_WP_PUBLIC_H2_TLS_CERT_FILE"
internal const val ENV_WP_PUBLIC_H2_TLS_KEY_FILE = "BGOW_WP_PUBLIC_H2_TLS_KEY_FILE"
internal const val ENV_WP_PUBLIC_H2_AUTHORITY = "BGOW_WP_PUBLIC_H2_AUTHORITY"
internal const val DEFAULT_WP_PUBLIC_H2_PORT = 8443
internal const val DEFAULT_WP_PUBLIC_H2_AUTHORITY = "wallet-provider.bg-open-wallet.test"

data class PublicH2ListenerConfig(
    val host: String,
    val port: Int,
    val certFile: Path,
    val keyFile: Path,
    val authority: String = DEFAULT_WP_PUBLIC_H2_AUTHORITY,
)

internal fun publicH2ListenerConfigFromEnvironment(environment: Map<String, String>): PublicH2ListenerConfig? {
    val rawEnabled = environment[ENV_WP_PUBLIC_H2_ENABLED]?.trim()
    val cert = environment[ENV_WP_PUBLIC_H2_TLS_CERT_FILE]?.trim()?.takeIf(String::isNotEmpty)
    val key = environment[ENV_WP_PUBLIC_H2_TLS_KEY_FILE]?.trim()?.takeIf(String::isNotEmpty)
    val enabled = when {
        rawEnabled == null || rawEnabled.isEmpty() -> cert != null || key != null
        rawEnabled.equals("true", ignoreCase = true) -> true
        rawEnabled.equals("false", ignoreCase = true) -> {
            require(cert == null && key == null) {
                "$ENV_WP_PUBLIC_H2_ENABLED=false conflicts with public HTTP/2 TLS file variables"
            }
            false
        }
        else -> throw IllegalArgumentException("$ENV_WP_PUBLIC_H2_ENABLED must be 'true' or 'false'")
    }
    if (!enabled) return null
    require(cert != null && key != null) {
        "Public HTTP/2 TLS listener requires $ENV_WP_PUBLIC_H2_TLS_CERT_FILE and $ENV_WP_PUBLIC_H2_TLS_KEY_FILE"
    }
    val rawPort = environment[ENV_WP_PUBLIC_H2_PORT]?.trim()?.takeIf(String::isNotEmpty)
    val port = if (rawPort == null) DEFAULT_WP_PUBLIC_H2_PORT else {
        requireNotNull(rawPort.toIntOrNull()?.takeIf { it in 1..65_535 }) {
            "$ENV_WP_PUBLIC_H2_PORT must be an integer within 1..65535"
        }
    }
    val host = environment[ENV_WP_PUBLIC_H2_BIND_HOST]?.trim()?.takeIf(String::isNotEmpty) ?: "0.0.0.0"
    val authority = environment[ENV_WP_PUBLIC_H2_AUTHORITY]?.trim()?.takeIf(String::isNotEmpty)
        ?: DEFAULT_WP_PUBLIC_H2_AUTHORITY
    require(!authority.contains('/') && !authority.contains('?') && !authority.contains('#') && !authority.contains('@')) {
        "$ENV_WP_PUBLIC_H2_AUTHORITY must be a plain authority host[:port]"
    }
    return PublicH2ListenerConfig(host, port, Path.of(cert), Path.of(key), authority)
}

internal fun loadServerTlsSslContext(certFile: Path, keyFile: Path): SSLContext {
    fun readableFile(path: Path, label: String): ByteArray {
        require(Files.isRegularFile(path) && Files.isReadable(path)) { "$label is not a readable regular file: $path" }
        val bytes = Files.readAllBytes(path)
        require(bytes.isNotEmpty()) { "$label must not be empty: $path" }
        return bytes
    }
    val certFactory = CertificateFactory.getInstance("X.509")
    val serverChain = certFactory.generateCertificates(readableFile(certFile, ENV_WP_PUBLIC_H2_TLS_CERT_FILE).inputStream())
        .map { it as X509Certificate }
    require(serverChain.isNotEmpty()) { "$ENV_WP_PUBLIC_H2_TLS_CERT_FILE contains no X.509 certificates" }
    val privateKey = parsePkcs8PemPrivateKey(readableFile(keyFile, ENV_WP_PUBLIC_H2_TLS_KEY_FILE).toString(Charsets.US_ASCII))
    val password = CharArray(0)
    val keyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setKeyEntry("server", privateKey, password, serverChain.toTypedArray())
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keyStore, password) }
    return SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, null, SecureRandom()) }
}

private const val WP_H2_FRAME_BYTES = 16_384
private const val WP_H2_STREAM = 1
private val WP_H2_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII)

private data class WpH2Header(val name: String, val value: String)
private data class WpH2Frame(val type: Int, val flags: Int, val stream: Int, val payload: ByteArray)

/**
 * Pure-JDK HTTP/2 cover listener for `SVC_WP_WIA_KA` (`/proof-of-age/v1/{run_id}/wallet-attestations`)
 * that preserves exact wire pseudo-header and regular-header order (`:method`, `:scheme`, `:authority`,
 * `:path`, `wallet-unit-authorization`, `content-type`, `content-encoding`, `accept-encoding`,
 * `content-length`, `cache-control`) before dispatching into [WalletProviderService].
 */
class WalletAttestationH2Server(
    private val service: WalletProviderService,
    sslContext: SSLContext,
    bindAddress: InetAddress = InetAddress.getLoopbackAddress(),
    port: Int = 0,
    private val expectedAuthority: String = "wallet-provider.bg-open-wallet.test",
    private val coverReleaseDelay: Duration = Duration.ofMillis(5_000),
    private val coverReleaseWindowMax: Duration = Duration.ofMillis(5_100),
    private val coverNanoTime: () -> Long = System::nanoTime,
    private val coverSleep: (Long) -> Unit = Thread::sleep,
    private val random: SecureRandom = SecureRandom(),
) : AutoCloseable {
    private val tlsSockets = sslContext.socketFactory
    private val server = ServerSocket(port, 50, bindAddress)
    private val running = AtomicBoolean(true)
    private val executor = Executors.newVirtualThreadPerTaskExecutor()
    private val active = ConcurrentHashMap.newKeySet<Socket>()
    val localPort: Int get() = server.localPort

    private val acceptor = Thread.ofVirtual().name("svc-wp-h2-accept").start {
        while (running.get()) {
            val socket = try {
                server.accept()
            } catch (_: java.net.SocketException) {
                break
            }
            active.add(socket)
            executor.execute {
                try {
                    handle(socket)
                } catch (_: IOException) {
                    // Transport / TLS failure before a response could be framed.
                } finally {
                    runCatching { socket.close() }
                    active.remove(socket)
                }
            }
        }
    }

    override fun close() {
        if (!running.getAndSet(false)) return
        server.close()
        acceptor.join()
        active.forEach { runCatching { it.close() } }
        executor.close()
    }

    private fun handle(socket: Socket) {
        val layered = tlsSockets.createSocket(socket, socket.inetAddress.hostAddress, socket.port, true) as SSLSocket
        layered.use { tls ->
            tls.useClientMode = false
            tls.enabledProtocols = arrayOf("TLSv1.3")
            tls.sslParameters = tls.sslParameters.apply {
                applicationProtocols = arrayOf("h2")
                useCipherSuitesOrder = true
            }
            tls.soTimeout = 5_000
            tls.startHandshake()
            if (tls.applicationProtocol != "h2" || tls.session.protocol != "TLSv1.3") return
            tls.soTimeout = 10_000
            tls.tcpNoDelay = true
            val input = BufferedInputStream(tls.getInputStream())
            val output = BufferedOutputStream(tls.getOutputStream())
            try {
                readExact(input, WP_H2_PREFACE.size).also { if (!it.contentEquals(WP_H2_PREFACE)) return }
                writeFrame(output, 4, 0, 0, byteArrayOf(
                    0, 1, 0, 0, 0, 0, // SETTINGS_HEADER_TABLE_SIZE = 0
                    0, 3, 0, 0, 0, 1, // SETTINGS_MAX_CONCURRENT_STREAMS = 1
                ))
                output.flush()
                val headerFrame = readStreamFrame(input, output)
                if (headerFrame.type != 1 || headerFrame.stream != WP_H2_STREAM || headerFrame.flags and 4 == 0) return
                val headers = decodeHpackBlock(headerFrame.payload)
                val body = if (headerFrame.flags and 1 != 0) ByteArray(0) else readRequestBody(input, output)
                val completedAtNanos = coverNanoTime()
                val (status, paddedBody, issued) = processRequest(headers, body)
                waitCoverWindow(completedAtNanos)
                val releaseOpen = issued?.let(service::walletAttestationReleaseOpen) ?: service.issuanceOpen()
                if (!releaseOpen) {
                    sendPaddedResponse(
                        output,
                        400,
                        BgowPad.encode(
                            "{\"code\":\"WUA_ATTESTATION_EXPIRED\"}".toByteArray(StandardCharsets.UTF_8),
                            WALLET_ATTESTATION_BODY_BYTES,
                            random,
                        ),
                    )
                } else {
                    sendPaddedResponse(output, status, paddedBody)
                }
            } catch (_: Exception) {
                // Close connection on unframeable wire failure.
            } finally {
                runCatching {
                    writeFrame(output, 7, 0, 0, ByteBuffer.allocate(8).putInt(WP_H2_STREAM).putInt(0).array())
                    output.flush()
                }
                tls.session.invalidate()
            }
        }
    }

    private fun readRequestBody(input: BufferedInputStream, output: BufferedOutputStream): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        while (true) {
            val frame = readStreamFrame(input, output)
            if (frame.type != 0 || frame.stream != WP_H2_STREAM) throw EOFException()
            if (out.size() + frame.payload.size > WALLET_ATTESTATION_BODY_BYTES + 1) {
                throw WalletProviderException("WUA_WIA_WIRE_INVALID")
            }
            out.write(frame.payload)
            if (frame.payload.isNotEmpty()) {
                writeFrame(output, 8, 0, 0, ByteBuffer.allocate(4).putInt(frame.payload.size).array())
                writeFrame(output, 8, 0, WP_H2_STREAM, ByteBuffer.allocate(4).putInt(frame.payload.size).array())
                output.flush()
            }
            if (frame.flags and 1 != 0) return out.toByteArray()
        }
    }

    private fun processRequest(headers: List<WpH2Header>, encoded: ByteArray): Triple<Int, ByteArray, IssuanceResult?> {
        fun headerValue(name: String): String? = headers.singleOrNull { it.name == name }?.value
        return try {
            val names = headers.map(WpH2Header::name)
            if (names != WALLET_ATTESTATION_H2_HEADERS) {
                throw WalletProviderException("WUA_WIA_WIRE_INVALID")
            }
            val method = headerValue(":method")
            val scheme = headerValue(":scheme")
            val authority = headerValue(":authority")
            val path = headerValue(":path")
            if (method != "POST" || scheme != "https" || authority != expectedAuthority || path == null || '?' in path) {
                throw WalletProviderException("WUA_WIA_WIRE_INVALID")
            }
            val match = Regex("^/proof-of-age/v1/([^/]+)/wallet-attestations$").matchEntire(path)
                ?: throw WalletProviderException("WUA_WIA_WIRE_INVALID")
            val runId = match.groupValues[1]
            service.requireRun(runId)
            if (headerValue("content-type") != "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json" ||
                headerValue("content-encoding") != "bgow-pad-v1" ||
                headerValue("accept-encoding") != "bgow-pad-v1" ||
                headerValue("cache-control") != "no-store" ||
                headerValue("content-length") != WALLET_ATTESTATION_BODY_BYTES.toString() ||
                encoded.size != WALLET_ATTESTATION_BODY_BYTES
            ) {
                throw WalletProviderException("WUA_WIA_WIRE_INVALID")
            }
            val authorization = headerValue("wallet-unit-authorization")
                ?: throw WalletProviderException("WUA_BINDING_FAILED")
            val inner = BgowPad.decode(encoded, WALLET_ATTESTATION_BODY_BYTES)
            val text = decodeStrictUtf8(inner)
            val baseFields = setOf(
                "c_nonce", "credential_format", "issuance_process_id", "ordered_target_public_keys",
                "profile_id", "target_issuer", "device_evidence", "device_evidence_signature",
            )
            val parsed = Json.parse(text) as? JsonValue.Object ?: throw WalletProviderException("WUA_WIA_WIRE_INVALID")
            if (!parsed.fields.keys.containsAll(baseFields) || !(baseFields + "hardware_attestation").containsAll(parsed.fields.keys) ||
                Json.canonical(parsed) != text
            ) {
                throw WalletProviderException("WUA_WIA_WIRE_INVALID")
            }
            service.requireProfile(parsed.string("profile_id"))
            val targetKeys = (parsed.fields["ordered_target_public_keys"] as? JsonValue.Array)?.values?.map { value ->
                val jwk = value as? JsonValue.Object ?: throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                if (jwk.fields.keys != setOf("crv", "kty", "x", "y") || jwk.string("crv") != "P-256" || jwk.string("kty") != "EC") {
                    throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                }
                P256PublicJwk(jwk.string("x"), jwk.string("y")).requireValid()
            } ?: throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
            val kind = runCatching { IssuanceKind.valueOf(parsed.string("credential_format")) }.getOrNull()
                ?: throw WalletProviderException("WUA_WIA_WIRE_INVALID")
            val command = IssueCommand(
                authorization, parsed.string("issuance_process_id"), kind, parsed.string("target_issuer"),
                parsed.string("c_nonce"), targetKeys, Encoding.sha256Hex(inner),
                TargetKeyDeviceEvidence(
                    Encoding.decodeBase64Url(parsed.string("device_evidence")),
                    Encoding.decodeBase64Url(parsed.string("device_evidence_signature")),
                ),
                walletAttestationEndpoint = "https://$expectedAuthority/proof-of-age/v1/$runId/wallet-attestations",
                earliestResponseReleaseAt = service.walletAttestationReleaseAt(coverReleaseDelay),
            )
            val hardwareAttestation = parsed.fields["hardware_attestation"]?.let { value ->
                value as? JsonValue.Object ?: throw WalletProviderException("WUA_WIA_WIRE_INVALID")
            }
            val result = if (hardwareAttestation != null) {
                service.issueWithHttpHardwareAttestation(command, hardwareAttestation)
            } else {
                service.issue(command)
            }
            val bytes = result.paddedResponse?.bytes() ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
            Triple(200, bytes, result)
        } catch (error: WalletProviderException) {
            val code = error.code
            val status = when (code) {
                "WUA_BINDING_FAILED", "WUA_RECOVERY_ENROLLMENT_REQUIRED", "WUA_USER_CONTROL_FAILED", "WUA_UNIT_UNAVAILABLE" -> 401
                "WUA_REPLAY", "WUA_AMBIGUOUS_RESULT", "WUA_ATTESTATION_REPLAY", "WUA_NONCE_REPLAY",
                "WUA_ISSUER_NONCE_REPLAY", "WUA_PROCESS_REPLAY_OR_BINDING_FAILED", "WUA_PID_FORMAT_ORDER_INVALID" -> 409
                else -> 400
            }
            Triple(
                status,
                BgowPad.encode(
                    Json.objectOf("code" to Json.quote(code)).toByteArray(StandardCharsets.UTF_8),
                    WALLET_ATTESTATION_BODY_BYTES,
                    random,
                ),
                null,
            )
        }
    }

    private fun waitCoverWindow(completedAtNanos: Long) {
        val delayNanos = coverReleaseDelay.toNanos()
        val maxWindowNanos = coverReleaseWindowMax.toNanos()
        if (delayNanos <= 0L) return
        val remainingNanos = (completedAtNanos + delayNanos) - coverNanoTime()
        if (remainingNanos > 0L) {
            coverSleep((remainingNanos + 999_999L) / 1_000_000L)
        }
        val elapsedNanos = coverNanoTime() - completedAtNanos
        if (maxWindowNanos > 0L && elapsedNanos > maxWindowNanos) {
            throw IOException("Cover response window exceeded")
        }
    }

    private fun sendPaddedResponse(output: BufferedOutputStream, status: Int, body: ByteArray) {
        val responseHeaders = listOf(
            WpH2Header(":status", status.toString()),
            WpH2Header("content-type", "application/vnd.bg-open-wallet.wallet-attestation-response.v1+json"),
            WpH2Header("content-encoding", "bgow-pad-v1"),
            WpH2Header("content-length", body.size.toString()),
            WpH2Header("cache-control", "no-store"),
        )
        writeFrame(output, 1, 4, WP_H2_STREAM, encodeNeverIndexed(responseHeaders))
        var offset = 0
        while (offset < body.size) {
            val chunk = minOf(WP_H2_FRAME_BYTES, body.size - offset)
            val end = offset + chunk == body.size
            writeFrame(output, 0, if (end) 1 else 0, WP_H2_STREAM, body.copyOfRange(offset, offset + chunk))
            offset += chunk
        }
        output.flush()
    }

    private fun readStreamFrame(input: BufferedInputStream, output: BufferedOutputStream): WpH2Frame {
        while (true) {
            val frame = readFrame(input)
            when (frame.type) {
                4 -> if (frame.flags and 1 == 0) {
                    writeFrame(output, 4, 1, 0, ByteArray(0))
                    output.flush()
                }
                6 -> if (frame.flags and 1 == 0) {
                    writeFrame(output, 6, 1, 0, frame.payload)
                    output.flush()
                }
                8 -> Unit // WINDOW_UPDATE
                else -> return frame
            }
        }
    }

    private fun readFrame(input: BufferedInputStream): WpH2Frame {
        val header = readExact(input, 9)
        val length = ((header[0].toInt() and 0xff) shl 16) or ((header[1].toInt() and 0xff) shl 8) or (header[2].toInt() and 0xff)
        if (length > WP_H2_FRAME_BYTES) throw IOException("HTTP/2 frame too large")
        val type = header[3].toInt() and 0xff
        val flags = header[4].toInt() and 0xff
        val stream = ByteBuffer.wrap(header, 5, 4).int and 0x7fffffff
        val payload = readExact(input, length)
        return WpH2Frame(type, flags, stream, payload)
    }

    private fun writeFrame(output: BufferedOutputStream, type: Int, flags: Int, stream: Int, payload: ByteArray) {
        output.write(byteArrayOf(
            ((payload.size ushr 16) and 0xff).toByte(),
            ((payload.size ushr 8) and 0xff).toByte(),
            (payload.size and 0xff).toByte(),
            type.toByte(),
            flags.toByte(),
            ((stream ushr 24) and 0x7f).toByte(),
            ((stream ushr 16) and 0xff).toByte(),
            ((stream ushr 8) and 0xff).toByte(),
            (stream and 0xff).toByte(),
        ))
        output.write(payload)
    }

    private fun readExact(input: BufferedInputStream, count: Int): ByteArray {
        val buffer = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(buffer, offset, count - offset)
            if (read < 0) throw EOFException()
            offset += read
        }
        return buffer
    }

    private fun decodeStrictUtf8(bytes: ByteArray): String = try {
        StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (_: CharacterCodingException) {
        throw WalletProviderException("WUA_WIA_WIRE_INVALID")
    }

    private fun encodeNeverIndexed(headers: List<WpH2Header>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for ((name, value) in headers) {
            out.write(0x10)
            writeHpackString(out, name)
            writeHpackString(out, value)
        }
        return out.toByteArray()
    }

    private fun writeHpackString(out: java.io.ByteArrayOutputStream, text: String) {
        val bytes = text.toByteArray(StandardCharsets.US_ASCII)
        writeHpackInt(out, 0, 7, bytes.size)
        out.write(bytes)
    }

    private fun writeHpackInt(out: java.io.ByteArrayOutputStream, prefix: Int, bits: Int, value: Int) {
        val max = (1 shl bits) - 1
        if (value < max) {
            out.write(prefix or value)
        } else {
            out.write(prefix or max)
            var remaining = value - max
            while (remaining >= 128) {
                out.write((remaining and 0x7f) or 0x80)
                remaining = remaining ushr 7
            }
            out.write(remaining)
        }
    }

    private fun decodeHpackBlock(block: ByteArray): List<WpH2Header> {
        val headers = mutableListOf<WpH2Header>()
        var index = 0
        fun readInt(prefixBits: Int): Int {
            if (index >= block.size) throw IOException("Truncated HPACK integer")
            val mask = (1 shl prefixBits) - 1
            var value = block[index++].toInt() and mask
            if (value < mask) return value
            var shift = 0
            while (true) {
                if (index >= block.size || shift > 28) throw IOException("Invalid HPACK integer")
                val b = block[index++].toInt() and 0xff
                value += (b and 0x7f) shl shift
                if (b and 0x80 == 0) return value
                shift += 7
            }
        }
        fun readString(): String {
            if (index >= block.size) throw IOException("Truncated HPACK string")
            val huffman = (block[index].toInt() and 0x80) != 0
            if (huffman) throw IOException("Huffman coding prohibited")
            val length = readInt(7)
            if (length < 0 || index + length > block.size) throw IOException("Invalid HPACK string length")
            val text = String(block, index, length, StandardCharsets.US_ASCII)
            index += length
            return text
        }
        while (index < block.size) {
            val first = block[index].toInt() and 0xff
            when {
                (first and 0x80) != 0 -> {
                    val tableIndex = readInt(7)
                    val entry = HPACK_STATIC_TABLE.getOrNull(tableIndex) ?: throw IOException("Unsupported HPACK static index")
                    headers += WpH2Header(entry.first, entry.second)
                }
                (first and 0xf0) == 0x10 || (first and 0xf0) == 0x00 -> {
                    val nameIndex = readInt(4)
                    val name = if (nameIndex == 0) readString() else {
                        HPACK_STATIC_TABLE.getOrNull(nameIndex)?.first ?: throw IOException("Unsupported HPACK static name index")
                    }
                    val value = readString()
                    headers += WpH2Header(name, value)
                }
                (first and 0xe0) == 0x20 -> {
                    val size = readInt(5)
                    if (size != 0) throw IOException("Non-zero HPACK dynamic table size prohibited")
                }
                else -> throw IOException("Unsupported HPACK representation")
            }
        }
        return headers
    }

    companion object {
        fun start(
            service: WalletProviderService,
            config: PublicH2ListenerConfig,
            coverReleaseDelay: Duration = Duration.ofMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MS),
        ): WalletAttestationH2Server = WalletAttestationH2Server(
            service = service,
            sslContext = loadServerTlsSslContext(config.certFile, config.keyFile),
            bindAddress = InetAddress.getByName(config.host),
            port = config.port,
            expectedAuthority = config.authority,
            coverReleaseDelay = coverReleaseDelay,
            coverReleaseWindowMax = if (coverReleaseDelay > Duration.ZERO) {
                coverReleaseDelay.plusMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MAX_MS - WALLET_ATTESTATION_RELEASE_WINDOW_MS)
            } else Duration.ZERO,
        )

        private val HPACK_STATIC_TABLE: List<Pair<String, String>?> = listOf(
            null,
            ":authority" to "",
            ":method" to "GET",
            ":method" to "POST",
            ":path" to "/",
            ":path" to "/index.html",
            ":scheme" to "http",
            ":scheme" to "https",
            ":status" to "200",
            ":status" to "204",
            ":status" to "206",
            ":status" to "304",
            ":status" to "400",
            ":status" to "404",
            ":status" to "500",
            "accept-charset" to "",
            "accept-encoding" to "gzip, deflate",
            "accept-language" to "",
            "accept-ranges" to "",
            "accept" to "",
            "access-control-allow-origin" to "",
            "age" to "",
            "allow" to "",
            "authorization" to "",
            "cache-control" to "",
            "content-disposition" to "",
            "content-encoding" to "",
            "content-language" to "",
            "content-length" to "",
            "content-location" to "",
            "content-range" to "",
            "content-type" to "",
        )
    }
}
