package bg.openwallet.adapters.notifications

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.net.URLEncoder
import java.net.UnknownHostException
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.ExecutionException
import java.util.concurrent.Flow
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

/**
 * Privacy-preserving event categories permitted to cross external push or webhook boundaries.
 * No holder identity, credential claim, or relying-party transaction detail is ever transmitted.
 */
enum class NotificationEventType {
    CREDENTIAL_ISSUANCE_READY,
    CREDENTIAL_REVOCATION_SYNC,
    WALLET_UNIT_ACTION_REQUIRED,
    BATCH_REPLENISHMENT_DUE,
}

class PrivacyPolicyViolationException(message: String) : IllegalArgumentException(message)

class NotificationTransportSecurityException(message: String) : IllegalArgumentException(message)

class NotificationDeliveryException(
    message: String,
    val statusCode: Int? = null,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

/**
 * Enforces zero-PII invariants on all outbound notification payloads before any network I/O.
 */
object PrivacyGuard {
    private val opaqueTokenRegex = Regex("^[A-Za-z0-9_-]{8,128}$")
    private val digitRunRegex = Regex("\\d{10,}")
    private const val OPAQUE_ID_ALPHABET = "bcdfghjklmnpqrsv"

    /** One or more adjacent dashes, underscores or dots form a single separator. */
    private val personalIdSeparatorRegex = Regex("[-_.]+")
    private val segmentedPersonalIdRegex = Regex("\\b\\d{2}[-.\\s]\\d{2}[-.\\s]\\d{2}[-.\\s]\\d{4}\\b")
    private val emailRegex = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
    private val cyrillicRegex = Regex("\\p{IsCyrillic}")
    private val whitespaceRegex = Regex("\\s")
    private val humanNameRegex = Regex("^[A-Z][a-z]+([\\s._-][A-Z][a-z]+)+$")
    private val delimitedShortPiiMarkerRegex = Regex("(?i)(?:^|[_-])(egn|lnch|email|phone)(?:[_-]|$)")
    private val longForbiddenPiiFragments = listOf(
        "passport",
        "fullname",
        "full_name",
        "given_name",
        "family_name",
        "birthdate",
        "birth_date",
        "address",
        "citizen",
    )

    /**
     * Generates an opaque event or correlation ID with UUIDv4 randomness. Encoding the hex digits
     * as lowercase consonants preserves the random bits and avoids numeric runs and PII markers.
     */
    fun generateSafeOpaqueId(): String = buildString(32) {
        for (char in UUID.randomUUID().toString()) {
            if (char != '-') append(OPAQUE_ID_ALPHABET[char.digitToInt(16)])
        }
    }

    fun validateOpaqueIdentifier(fieldName: String, value: String) {
        if (value.isBlank()) {
            throw PrivacyPolicyViolationException("$fieldName must not be blank")
        }
        assertNoPiiPatterns(fieldName, value)
        if (value.all { it in '0'..'9' }) {
            // An all-digit "identifier" is indistinguishable from a phone number (e.g. 0888123456),
            // EGN, LNCh or account number; opaque identifiers must carry non-digit characters.
            throw PrivacyPolicyViolationException("$fieldName must not be an all-digit value (phone number / personal identifier risk)")
        }
        if (!opaqueTokenRegex.matches(value)) {
            throw PrivacyPolicyViolationException(
                "$fieldName must be an opaque ASCII identifier matching [A-Za-z0-9_-]{8,128} (free-form names or punctuation rejected)",
            )
        }
    }

    fun assertNoPiiPatterns(fieldName: String, value: String) {
        if (whitespaceRegex.containsMatchIn(value)) {
            throw PrivacyPolicyViolationException("$fieldName contains whitespace indicative of free-form text or holder name")
        }
        if (cyrillicRegex.containsMatchIn(value)) {
            throw PrivacyPolicyViolationException("$fieldName contains Cyrillic script indicative of holder PII")
        }
        if (emailRegex.containsMatchIn(value)) {
            throw PrivacyPolicyViolationException("$fieldName contains an email address (PII forbidden)")
        }
        // Check contiguous digit runs, segmented dd-dd-dd-dddd renderings and collapsed runs of
        // adjacent whole numeric tokens for a 10-digit EGN or LNCh.
        val personalIdCandidates = digitRunRegex.findAll(value).flatMap { run -> run.value.windowedSequence(10) } +
            segmentedPersonalIdRegex.findAll(value).map { match -> match.value.filter(Char::isDigit) } +
            collapsedDigitTokenRuns(value).asSequence().flatMap { collapsed -> collapsed.windowedSequence(10) }
        for (candidate in personalIdCandidates) {
            if (isValidBulgarianEgn(candidate)) {
                throw PrivacyPolicyViolationException("$fieldName contains a valid 10-digit Bulgarian EGN personal identifier (PII forbidden)")
            }
            if (isValidBulgarianLnch(candidate)) {
                throw PrivacyPolicyViolationException("$fieldName contains a valid 10-digit Bulgarian LNCh personal identifier (PII forbidden)")
            }
        }
        if (humanNameRegex.matches(value)) {
            throw PrivacyPolicyViolationException("$fieldName matches a free-form personal name pattern (PII forbidden)")
        }
        val shortMatch = delimitedShortPiiMarkerRegex.find(value)
        if (shortMatch != null) {
            throw PrivacyPolicyViolationException(
                "$fieldName contains forbidden PII marker '${shortMatch.groupValues[1].lowercase(Locale.ROOT)}'",
            )
        }
        val lowered = value.lowercase(Locale.ROOT)
        for (fragment in longForbiddenPiiFragments) {
            if (lowered.contains(fragment)) {
                throw PrivacyPolicyViolationException("$fieldName contains forbidden PII marker '$fragment'")
            }
        }
    }

    /**
     * Splits [value] on runs of `-`, `_` or `.` and joins each consecutive run of at least two
     * ASCII-decimal tokens when they total at least ten digits. A mixed token ends the run.
     * For example, `evt_75__23--16_9263` yields `7523169263`. In `a75_23_16_9263` the
     * run starts at `23` and falls short of ten digits. Contiguous windows are checked separately.
     *
     * About 0.56% of random UUIDv4 strings contain a window that passes EGN or LNCh validation.
     * A UUID's hex groups can be entirely decimal, and its 12-character tail can contain a
     * 10-digit window even if the group also contains letters.
     */
    internal fun collapsedDigitTokenRuns(value: String): List<String> {
        val result = mutableListOf<String>()
        val run = mutableListOf<String>()
        fun flush() {
            if (run.size >= 2) {
                val collapsed = run.joinToString("")
                if (collapsed.length >= 10) result += collapsed
            }
            run.clear()
        }
        for (token in value.split(personalIdSeparatorRegex)) {
            if (token.isNotEmpty() && token.all { it in '0'..'9' }) run += token else flush()
        }
        flush()
        return result
    }

    /**
     * Checks for a 10-digit Bulgarian EGN encoding a valid birth date and a matching mod-11
     * check digit. The month range identifies the century.
     */
    fun isValidBulgarianEgn(candidate: String): Boolean {
        if (candidate.length != 10 || !candidate.all { it in '0'..'9' }) return false
        val digits = candidate.map { it - '0' }
        val yy = digits[0] * 10 + digits[1]
        val mm = digits[2] * 10 + digits[3]
        val dd = digits[4] * 10 + digits[5]
        val (year, month) = when (mm) {
            in 1..12 -> 1900 + yy to mm
            in 21..32 -> 1800 + yy to mm - 20
            in 41..52 -> 2000 + yy to mm - 40
            else -> return false
        }
        if (dd < 1 || dd > java.time.YearMonth.of(year, month).lengthOfMonth()) return false
        val sum = EGN_WEIGHTS.indices.sumOf { EGN_WEIGHTS[it] * digits[it] }
        val check = (sum % 11).let { if (it == 10) 0 else it }
        return check == digits[9]
    }

    private val EGN_WEIGHTS = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)

    /**
     * True for a 10-digit string whose last digit equals the Bulgarian LNCh (personal number of a
     * foreigner) check digit: sum of the first nine digits weighted 21,19,17,13,11,9,7,3,1, mod 10.
     * The degenerate all-zero value is never a valid LNCh.
     */
    fun isValidBulgarianLnch(candidate: String): Boolean {
        if (candidate.length != 10 || !candidate.all { it in '0'..'9' }) return false
        if (candidate == "0000000000") return false
        val sum = LNCH_WEIGHTS.indices.sumOf { LNCH_WEIGHTS[it] * (candidate[it] - '0') }
        return sum % 10 == candidate[9] - '0'
    }

    private val LNCH_WEIGHTS = intArrayOf(21, 19, 17, 13, 11, 9, 7, 3, 1)

    fun validatePayload(payload: PrivacySafePayload) {
        validateOpaqueIdentifier("eventId", payload.eventId)
        validateOpaqueIdentifier("opaqueCorrelationId", payload.opaqueCorrelationId)
        if (payload.timestampEpochSeconds <= 0L) {
            throw PrivacyPolicyViolationException("timestampEpochSeconds must be positive")
        }
    }
}

/**
 * Strictly bounded, privacy-safe notification payload carrying only opaque wake-up metadata.
 */
data class PrivacySafePayload(
    val eventId: String,
    val eventType: NotificationEventType,
    val opaqueCorrelationId: String,
    val timestampEpochSeconds: Long,
) {
    init {
        PrivacyGuard.validatePayload(this)
    }

    fun toCanonicalJson(): String {
        PrivacyGuard.validatePayload(this)
        return buildString {
            append('{')
            append("\"event_id\":\"").append(escapeJson(eventId)).append("\",")
            append("\"event_type\":\"").append(eventType.name).append("\",")
            append("\"opaque_correlation_id\":\"").append(escapeJson(opaqueCorrelationId)).append("\",")
            append("\"timestamp_epoch_seconds\":").append(timestampEpochSeconds)
            append('}')
        }
    }
}

data class NotificationDeliveryResult(
    val transport: String,
    val statusCode: Int,
    val remoteMessageId: String?,
)

sealed interface NotificationTarget {
    data class FcmDevice(val registrationToken: String) : NotificationTarget {
        /** Device push tokens are stable per-holder identifiers; never render them in logs. */
        override fun toString(): String = "FcmDevice(registrationToken=[REDACTED])"
    }

    data class ApnsDevice(val deviceTokenHex: String) : NotificationTarget {
        /** Device push tokens are stable per-holder identifiers; never render them in logs. */
        override fun toString(): String = "ApnsDevice(deviceTokenHex=[REDACTED])"
    }

    data object SignedWebhook : NotificationTarget {
        override fun toString(): String = "SignedWebhook"
    }
}

internal object TransportSecurity {
    const val MAX_RESPONSE_BYTES: Int = 256 * 1024

    fun requireHttpsUri(
        label: String,
        uri: URI,
        allowLoopbackForTest: Boolean = false,
        requireDnsResolution: Boolean = false,
    ): URI {
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        if (scheme != "https") {
            throw NotificationTransportSecurityException("$label must use https:// scheme, got '${uri.scheme ?: "<none>"}'")
        }
        val host = uri.host
        if (host.isNullOrBlank()) {
            throw NotificationTransportSecurityException("$label must specify a non-blank host")
        }
        if (uri.userInfo != null) {
            throw NotificationTransportSecurityException("$label must not embed userInfo credentials in URI")
        }
        if (uri.rawQuery != null || uri.rawFragment != null) {
            throw NotificationTransportSecurityException("$label must not contain query or fragment in URI")
        }
        validateHostNotBlocked(label, host, allowLoopbackForTest, requireDnsResolution)
        return uri
    }

    private fun validateHostNotBlocked(
        label: String,
        rawHost: String,
        allowLoopbackForTest: Boolean,
        requireDnsResolution: Boolean,
    ) {
        val bareHost = rawHost.trim().removePrefix("[").removeSuffix("]").lowercase(Locale.ROOT)
        if (bareHost.isEmpty()) {
            throw NotificationTransportSecurityException("$label must specify a non-blank host")
        }
        if (!allowLoopbackForTest && (bareHost == "localhost" || bareHost.endsWith(".localhost"))) {
            throw NotificationTransportSecurityException(
                "$label loopback host '$bareHost' is refused unless allowLoopbackForTest=true",
            )
        }
        val addresses = try {
            InetAddress.getAllByName(bareHost)
        } catch (ex: UnknownHostException) {
            if (requireDnsResolution) {
                throw NotificationTransportSecurityException("$label failed to resolve host '$bareHost'")
            }
            return
        }
        if (addresses.isEmpty()) {
            throw NotificationTransportSecurityException("$label host '$bareHost' resolved to no IP addresses")
        }
        for (addr in addresses) {
            if (isBlockedAddress(addr, allowLoopbackForTest)) {
                throw NotificationTransportSecurityException(
                    "$label disallowed SSRF target host '$bareHost' (${addr.hostAddress})",
                )
            }
        }
    }

    private fun isBlockedAddress(addr: InetAddress, allowLoopbackForTest: Boolean): Boolean {
        if (addr.isLoopbackAddress) return !allowLoopbackForTest
        if (addr.isAnyLocalAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress || addr.isMulticastAddress) {
            return true
        }
        val bytes = addr.address
        return when (addr) {
            is Inet4Address -> isBlockedIpv4(bytes, 0, allowLoopbackForTest)
            is Inet6Address -> {
                val isV4Mapped = (0..9).all { bytes[it] == 0.toByte() } &&
                    bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()
                if (isV4Mapped) {
                    isBlockedIpv4(bytes, 12, allowLoopbackForTest)
                } else {
                    val b0 = bytes[0].toInt() and 0xFF
                    val b1 = bytes[1].toInt() and 0xFF
                    val b2 = bytes[2].toInt() and 0xFF
                    val b3 = bytes[3].toInt() and 0xFF
                    // Restrict strictly to IANA Global Unicast 2000::/3 (blocks NAT64, IPv4-compatible, SIIT, ULA, link-local, multicast, etc.)
                    if ((b0 and 0xE0) != 0x20) {
                        true
                    } else {
                        val isTeredo = b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x00 // 2001:0000::/32
                        val isDocumentation = b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8 // 2001:0db8::/32
                        val is6to4 = b0 == 0x20 && b1 == 0x02 // 2002::/16
                        isTeredo || isDocumentation || is6to4
                    }
                }
            }
            else -> true
        }
    }

    private fun isBlockedIpv4(bytes: ByteArray, offset: Int, allowLoopbackForTest: Boolean): Boolean {
        val b0 = bytes[offset].toInt() and 0xFF
        val b1 = bytes[offset + 1].toInt() and 0xFF
        if (b0 == 127) return !allowLoopbackForTest
        if (b0 == 0 || b0 == 10 || b0 >= 224) return true
        if (b0 == 100 && (b1 and 0xC0) == 64) return true
        if (b0 == 169 && b1 == 254) return true
        if (b0 == 172 && b1 in 16..31) return true
        if (b0 == 192 && b1 == 168) return true
        return false
    }

    fun createTls13HttpClient(
        sslContext: SSLContext?,
        version: HttpClient.Version,
        connectTimeout: Duration,
    ): HttpClient {
        val sslParameters = SSLParameters().apply {
            protocols = arrayOf("TLSv1.3")
            endpointIdentificationAlgorithm = "HTTPS"
        }
        val builder = HttpClient.newBuilder()
            .version(version)
            .connectTimeout(connectTimeout)
            .followRedirects(HttpClient.Redirect.NEVER)
            .sslParameters(sslParameters)
        if (sslContext != null) {
            builder.sslContext(sslContext)
        }
        return builder.build()
    }

    fun assertTls13Response(label: String, response: HttpResponse<*>) {
        val protocol = response.sslSession().orElse(null)?.protocol
        if (protocol != "TLSv1.3") {
            throw NotificationDeliveryException(
                "$label server negotiated non-TLSv1.3 protocol: $protocol",
                statusCode = response.statusCode(),
            )
        }
    }

    internal class NotificationResponseTooLargeException(message: String) : IOException(message)

    internal inline fun <reified T : Throwable> findCause(failure: Throwable): T? {
        var current: Throwable? = failure
        while (current != null) {
            if (current is T) return current
            current = current.cause
        }
        return null
    }

    /**
     * Sends [request] with a TOTAL deadline covering connect, headers and the complete response
     * body. [HttpRequest.timeout] alone only bounds the wait for response headers, so a peer that
     * drips the body byte-by-byte could otherwise hold the caller indefinitely. On expiry the
     * exchange is cancelled and an [HttpTimeoutException] is thrown.
     */
    fun sendWithTotalDeadline(
        client: HttpClient,
        request: HttpRequest,
        timeout: Duration,
        maxBytes: Int = MAX_RESPONSE_BYTES,
    ): HttpResponse<ByteArray> {
        val deadlineNanos = System.nanoTime() + timeout.toNanos()
        val future = client.sendAsync(request, boundedBodyHandler(maxBytes, deadlineNanos))
        try {
            return future.get(timeout.toNanos(), TimeUnit.NANOSECONDS)
        } catch (_: TimeoutException) {
            future.cancel(true)
            throw HttpTimeoutException("Notification exchange exceeded total deadline of $timeout")
        } catch (interrupted: InterruptedException) {
            future.cancel(true)
            Thread.currentThread().interrupt()
            throw IOException("Notification exchange interrupted", interrupted)
        } catch (failure: ExecutionException) {
            val cause = failure.cause ?: failure
            if (cause is IOException) throw cause
            throw IOException("Notification exchange failed", cause)
        }
    }

    internal fun timeoutMessage(label: String, failure: Throwable): String? =
        findCause<HttpTimeoutException>(failure)?.let { "$label exceeded total response deadline" }

    fun boundedBodyHandler(
        maxBytes: Int = MAX_RESPONSE_BYTES,
        deadlineNanos: Long? = null,
    ): HttpResponse.BodyHandler<ByteArray> =
        HttpResponse.BodyHandler { responseInfo ->
            val declared = responseInfo.headers().firstValueAsLong("content-length")
            val declaredTooLarge = declared.isPresent && declared.asLong > maxBytes.toLong()
            object : HttpResponse.BodySubscriber<ByteArray> {
                private val out = ByteArrayOutputStream()
                private val result = CompletableFuture<ByteArray>()
                private var subscription: Flow.Subscription? = null
                private var total: Long = 0L
                private var failed: Boolean = false

                override fun onSubscribe(sub: Flow.Subscription) {
                    subscription = sub
                    if (declaredTooLarge) {
                        failed = true
                        sub.cancel()
                        result.completeExceptionally(
                            NotificationResponseTooLargeException(
                                "Notification response Content-Length ${declared.asLong} exceeds $maxBytes bytes",
                            ),
                        )
                        return
                    }
                    sub.request(Long.MAX_VALUE)
                }

                override fun onNext(items: List<ByteBuffer>) {
                    if (failed) return
                    if (deadlineNanos != null && System.nanoTime() - deadlineNanos > 0) {
                        failed = true
                        subscription?.cancel()
                        result.completeExceptionally(
                            HttpTimeoutException("Notification response body exceeded total deadline"),
                        )
                        return
                    }
                    for (buf in items) {
                        val rem = buf.remaining()
                        if (total + rem > maxBytes.toLong()) {
                            failed = true
                            subscription?.cancel()
                            result.completeExceptionally(
                                NotificationResponseTooLargeException(
                                    "Notification response body exceeded $maxBytes bytes",
                                ),
                            )
                            return
                        }
                        val chunk = ByteArray(rem)
                        buf.get(chunk)
                        out.write(chunk)
                        total += rem
                    }
                }

                override fun onError(throwable: Throwable) {
                    if (!failed) {
                        failed = true
                        result.completeExceptionally(throwable)
                    }
                }

                override fun onComplete() {
                    if (!failed) {
                        result.complete(out.toByteArray())
                    }
                }

                override fun getBody(): CompletionStage<ByteArray> = result
            }
        }
}

private val APNS_NIST_P256_SPEC: ECParameterSpec =
    AlgorithmParameters.getInstance("EC").apply {
        init(ECGenParameterSpec("secp256r1"))
    }.getParameterSpec(ECParameterSpec::class.java)

internal fun isExactNistP256(spec: ECParameterSpec): Boolean =
    spec.curve == APNS_NIST_P256_SPEC.curve &&
        spec.generator == APNS_NIST_P256_SPEC.generator &&
        spec.order == APNS_NIST_P256_SPEC.order &&
        spec.cofactor == APNS_NIST_P256_SPEC.cofactor

internal fun base64UrlEncode(bytes: ByteArray): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

internal fun escapeJson(value: String): String {
    val sb = StringBuilder(value.length)
    for (ch in value) {
        when (ch) {
            '\\' -> sb.append("\\\\")
            '"' -> sb.append("\\\"")
            '\b' -> sb.append("\\b")
            '\u000C' -> sb.append("\\f")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> if (ch.code < 0x20) {
                sb.append("\\u%04x".format(ch.code))
            } else {
                sb.append(ch)
            }
        }
    }
    return sb.toString()
}

internal object NotificationJson {
    private const val MAX_DEPTH = 32

    fun parseObjectOrNull(raw: String): Map<String, Any?>? {
        if (raw.isBlank()) return null
        return try {
            val parsed = Parser(raw).parseRoot() as? Map<*, *> ?: return null
            val out = linkedMapOf<String, Any?>()
            for ((k, v) in parsed) {
                out[k as String] = v
            }
            out
        } catch (_: Exception) {
            null
        }
    }

    private class Parser(private val src: String) {
        private var pos = 0
        private var depth = 0

        fun parseRoot(): Any? {
            skipWs()
            val v = parseValue()
            skipWs()
            if (pos != src.length) throw IllegalArgumentException("Trailing JSON content")
            return v
        }

        private fun parseValue(): Any? {
            skipWs()
            if (pos >= src.length) throw IllegalArgumentException("Unexpected EOF")
            return when (src[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("Unexpected token '${src[pos]}'")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            if (++depth > MAX_DEPTH) throw IllegalArgumentException("Max JSON depth exceeded")
            try {
                expect('{')
                skipWs()
                val map = linkedMapOf<String, Any?>()
                if (peek() == '}') {
                    pos++
                    return map
                }
                while (true) {
                    skipWs()
                    val key = parseString()
                    if (map.containsKey(key)) throw IllegalArgumentException("Duplicate JSON key '$key'")
                    skipWs()
                    expect(':')
                    map[key] = parseValue()
                    skipWs()
                    when (peek()) {
                        ',' -> pos++
                        '}' -> {
                            pos++
                            return map
                        }
                        else -> throw IllegalArgumentException("Expected ',' or '}'")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseArray(): List<Any?> {
            if (++depth > MAX_DEPTH) throw IllegalArgumentException("Max JSON depth exceeded")
            try {
                expect('[')
                skipWs()
                val list = mutableListOf<Any?>()
                if (peek() == ']') {
                    pos++
                    return list
                }
                while (true) {
                    list.add(parseValue())
                    skipWs()
                    when (peek()) {
                        ',' -> pos++
                        ']' -> {
                            pos++
                            return list
                        }
                        else -> throw IllegalArgumentException("Expected ',' or ']'")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> {
                        if (pos >= src.length) throw IllegalArgumentException("Unterminated escape")
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) throw IllegalArgumentException("Truncated \\u escape")
                                val hex = src.substring(pos, pos + 4)
                                if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                                    throw IllegalArgumentException("Invalid \\u escape")
                                }
                                pos += 4
                                sb.append(hex.toInt(16).toChar())
                            }
                            else -> throw IllegalArgumentException("Invalid escape '\\$esc'")
                        }
                    }
                    ch.code < 0x20 -> throw IllegalArgumentException("Control char in JSON string")
                    else -> sb.append(ch)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        private fun parseLiteral(expected: String, value: Any?): Any? {
            if (!src.startsWith(expected, pos)) throw IllegalArgumentException("Expected $expected")
            pos += expected.length
            return value
        }

        private fun parseNumber(): Number {
            val start = pos
            if (peek() == '-') pos++
            if (pos >= src.length || src[pos] !in '0'..'9') throw IllegalArgumentException("Invalid number")
            if (src[pos] == '0') pos++ else while (pos < src.length && src[pos] in '0'..'9') pos++
            var isFloat = false
            if (peek() == '.') {
                isFloat = true
                pos++
                if (pos >= src.length || src[pos] !in '0'..'9') throw IllegalArgumentException("Invalid fraction")
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            if (peek() == 'e' || peek() == 'E') {
                isFloat = true
                pos++
                if (peek() == '+' || peek() == '-') pos++
                if (pos >= src.length || src[pos] !in '0'..'9') throw IllegalArgumentException("Invalid exponent")
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            val token = src.substring(start, pos)
            if (isFloat) {
                val d = token.toDouble()
                if (!d.isFinite()) throw IllegalArgumentException("Non-finite number")
                return d
            }
            return token.toLong()
        }

        private fun skipWs() {
            while (pos < src.length && src[pos] in " \t\r\n") pos++
        }

        private fun peek(): Char? = if (pos < src.length) src[pos] else null

        private fun expect(ch: Char) {
            if (pos >= src.length || src[pos] != ch) throw IllegalArgumentException("Expected '$ch'")
            pos++
        }
    }
}

internal fun extractJsonStringField(json: String, fieldName: String): String? =
    NotificationJson.parseObjectOrNull(json)?.get(fieldName) as? String

internal fun extractJsonLongField(json: String, fieldName: String): Long? =
    when (val v = NotificationJson.parseObjectOrNull(json)?.get(fieldName)) {
        is Long -> v
        is Int -> v.toLong()
        else -> null
    }

internal fun bytesToHex(bytes: ByteArray): String {
    val hexChars = "0123456789abcdef"
    val out = CharArray(bytes.size * 2)
    for (i in bytes.indices) {
        val v = bytes[i].toInt() and 0xFF
        out[i * 2] = hexChars[v ushr 4]
        out[i * 2 + 1] = hexChars[v and 0x0F]
    }
    return String(out)
}

internal fun hexToBytesOrNull(hex: String): ByteArray? {
    if (hex.length % 2 != 0) return null
    val out = ByteArray(hex.length / 2)
    for (i in out.indices) {
        val hi = Character.digit(hex[i * 2], 16)
        val lo = Character.digit(hex[i * 2 + 1], 16)
        if (hi < 0 || lo < 0) return null
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}

/**
 * Configuration for Firebase Cloud Messaging HTTP v1 transport using OAuth2 RS256 service account assertions.
 */
data class FcmV1Config(
    val projectId: String,
    val serviceAccountEmail: String,
    val serviceAccountPrivateKey: RSAPrivateKey,
    val privateKeyId: String? = null,
    val tokenEndpoint: URI = URI.create("https://oauth2.googleapis.com/token"),
    val fcmEndpointBase: URI = URI.create("https://fcm.googleapis.com"),
    val sslContext: SSLContext? = null,
    val clock: Clock = Clock.systemUTC(),
    val requestTimeout: Duration = Duration.ofSeconds(10),
    val allowLoopbackForTest: Boolean = false,
) {
    init {
        require(projectId.matches(Regex("^[a-z0-9][a-z0-9-]{2,62}$"))) {
            "FCM projectId must be a valid lowercase project identifier"
        }
        require(serviceAccountEmail.isNotBlank() && serviceAccountEmail.contains('@')) {
            "FCM serviceAccountEmail must be a valid service account email"
        }
        require(serviceAccountPrivateKey.modulus.bitLength() >= 2048) {
            "FCM serviceAccountPrivateKey RSA modulus must be >= 2048 bits"
        }
        TransportSecurity.requireHttpsUri("FCM tokenEndpoint", tokenEndpoint, allowLoopbackForTest, requireDnsResolution = false)
        TransportSecurity.requireHttpsUri("FCM fcmEndpointBase", fcmEndpointBase, allowLoopbackForTest, requireDnsResolution = false)
    }

    override fun toString(): String =
        "FcmV1Config(projectId='$projectId', serviceAccountEmail='$serviceAccountEmail', " +
            "serviceAccountPrivateKey=[REDACTED], privateKeyId=$privateKeyId, " +
            "tokenEndpoint=$tokenEndpoint, fcmEndpointBase=$fcmEndpointBase, " +
            "requestTimeout=$requestTimeout, allowLoopbackForTest=$allowLoopbackForTest)"
}

/**
 * Real FCM HTTP v1 sender using RS256 OAuth2 Service Account JWT assertion over TLS 1.3 HTTPS.
 */
class FcmV1Sender(
    private val config: FcmV1Config,
) : AutoCloseable {
    companion object {
        const val FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
        private const val JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
        private const val TOKEN_LIFETIME_SECONDS = 3600L
        private const val TOKEN_REFRESH_SKEW_SECONDS = 60L
        private val BEARER_TOKEN_REGEX = Regex("^[A-Za-z0-9._~+/=-]{1,4096}$")
    }

    private val httpClient: HttpClient = TransportSecurity.createTls13HttpClient(
        sslContext = config.sslContext,
        version = HttpClient.Version.HTTP_2,
        connectTimeout = config.requestTimeout,
    )

    private val tokenLock = Any()
    private var cachedAccessToken: String? = null
    private var cachedAccessTokenExpiry: Instant = Instant.EPOCH

    override fun close() {
        httpClient.close()
    }

    fun buildServiceAccountJwtAssertion(now: Instant = config.clock.instant()): String {
        val iat = now.epochSecond
        val exp = iat + TOKEN_LIFETIME_SECONDS
        val headerJson = buildString {
            append("{\"alg\":\"RS256\",\"typ\":\"JWT\"")
            if (!config.privateKeyId.isNullOrBlank()) {
                append(",\"kid\":\"").append(escapeJson(config.privateKeyId)).append('"')
            }
            append('}')
        }
        val claimsJson = buildString {
            append('{')
            append("\"iss\":\"").append(escapeJson(config.serviceAccountEmail)).append("\",")
            append("\"sub\":\"").append(escapeJson(config.serviceAccountEmail)).append("\",")
            append("\"scope\":\"").append(FCM_SCOPE).append("\",")
            append("\"aud\":\"").append(escapeJson(config.tokenEndpoint.toString())).append("\",")
            append("\"iat\":").append(iat).append(',')
            append("\"exp\":").append(exp)
            append('}')
        }
        val signingInput = "${base64UrlEncode(headerJson.toByteArray(StandardCharsets.UTF_8))}." +
            base64UrlEncode(claimsJson.toByteArray(StandardCharsets.UTF_8))
        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(config.serviceAccountPrivateKey)
        signer.update(signingInput.toByteArray(StandardCharsets.US_ASCII))
        val signatureBytes = signer.sign()
        return "$signingInput.${base64UrlEncode(signatureBytes)}"
    }

    private fun obtainAccessToken(forceRefresh: Boolean = false): String {
        val now = config.clock.instant()
        if (!forceRefresh) {
            synchronized(tokenLock) {
                val current = cachedAccessToken
                if (current != null && now.isBefore(cachedAccessTokenExpiry.minusSeconds(TOKEN_REFRESH_SKEW_SECONDS))) {
                    return current
                }
            }
        }
        // Perform network I/O outside tokenLock to avoid blocking concurrent threads on I/O.
        TransportSecurity.requireHttpsUri(
            "FCM tokenEndpoint",
            config.tokenEndpoint,
            allowLoopbackForTest = config.allowLoopbackForTest,
            requireDnsResolution = true,
        )
        val assertion = buildServiceAccountJwtAssertion(now)
        val formBody = "grant_type=${URLEncoder.encode(JWT_BEARER_GRANT, StandardCharsets.UTF_8)}" +
            "&assertion=${URLEncoder.encode(assertion, StandardCharsets.UTF_8)}"
        val request = HttpRequest.newBuilder(config.tokenEndpoint)
            .timeout(config.requestTimeout)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(formBody, StandardCharsets.UTF_8))
            .build()
        val response = try {
            TransportSecurity.sendWithTotalDeadline(httpClient, request, config.requestTimeout)
        } catch (ex: Exception) {
            val oversized = TransportSecurity.findCause<TransportSecurity.NotificationResponseTooLargeException>(ex)
            if (oversized != null) {
                throw NotificationDeliveryException("FCM OAuth2 token response too large", cause = oversized)
            }
            val timedOut = TransportSecurity.timeoutMessage("FCM OAuth2 token exchange", ex)
            if (timedOut != null) {
                throw NotificationDeliveryException(timedOut, cause = ex)
            }
            throw NotificationDeliveryException("FCM OAuth2 token exchange transport failure", cause = ex)
        }
        TransportSecurity.assertTls13Response("FCM OAuth2", response)
        if (response.statusCode() !in 200..299) {
            throw NotificationDeliveryException(
                "FCM OAuth2 token exchange failed with HTTP ${response.statusCode()}",
                statusCode = response.statusCode(),
            )
        }
        val bodyText = String(response.body(), StandardCharsets.UTF_8)
        val parsedObj = NotificationJson.parseObjectOrNull(bodyText)
            ?: throw NotificationDeliveryException(
                "FCM OAuth2 token response is not valid JSON",
                statusCode = response.statusCode(),
            )
        val accessToken = (parsedObj["access_token"] as? String)?.trim()
            ?.takeIf { it.isNotBlank() }
            ?: throw NotificationDeliveryException(
                "FCM OAuth2 token response missing access_token",
                statusCode = response.statusCode(),
            )
        if (!BEARER_TOKEN_REGEX.matches(accessToken)) {
            throw NotificationDeliveryException(
                "FCM OAuth2 access_token contains disallowed characters",
                statusCode = response.statusCode(),
            )
        }
        val expiresIn = when (val expVal = parsedObj["expires_in"]) {
            is Long -> expVal
            is Int -> expVal.toLong()
            else -> TOKEN_LIFETIME_SECONDS
        }
        val expiry = now.plusSeconds(expiresIn.coerceIn(120L, 86_400L))
        synchronized(tokenLock) {
            cachedAccessToken = accessToken
            cachedAccessTokenExpiry = expiry
        }
        return accessToken
    }

    private fun invalidateCachedToken(staleToken: String) {
        synchronized(tokenLock) {
            if (cachedAccessToken == staleToken) {
                cachedAccessToken = null
                cachedAccessTokenExpiry = Instant.EPOCH
            }
        }
    }

    fun send(deviceRegistrationToken: String, payload: PrivacySafePayload): NotificationDeliveryResult {
        PrivacyGuard.validatePayload(payload)
        require(deviceRegistrationToken.isNotBlank() && !deviceRegistrationToken.any { it.isWhitespace() || it.isISOControl() }) {
            "FCM deviceRegistrationToken must be non-blank without whitespace or control characters"
        }

        val base = config.fcmEndpointBase.toString().trimEnd('/')
        val sendUri = TransportSecurity.requireHttpsUri(
            "FCM send URI",
            URI.create("$base/v1/projects/${config.projectId}/messages:send"),
            allowLoopbackForTest = config.allowLoopbackForTest,
            requireDnsResolution = true,
        )
        // Data-only silent message: strictly zero PII, no visible notification title/body.
        val bodyJson = buildString {
            append("{\"message\":{")
            append("\"token\":\"").append(escapeJson(deviceRegistrationToken)).append("\",")
            append("\"data\":{")
            append("\"event_id\":\"").append(escapeJson(payload.eventId)).append("\",")
            append("\"event_type\":\"").append(payload.eventType.name).append("\",")
            append("\"opaque_correlation_id\":\"").append(escapeJson(payload.opaqueCorrelationId)).append("\",")
            append("\"timestamp_epoch_seconds\":\"").append(payload.timestampEpochSeconds).append('"')
            append("}}}")
        }

        var token = obtainAccessToken(forceRefresh = false)
        var response = executeSend(sendUri, token, bodyJson)
        if (response.statusCode() == 401) {
            invalidateCachedToken(token)
            token = obtainAccessToken(forceRefresh = true)
            response = executeSend(sendUri, token, bodyJson)
        }
        if (response.statusCode() !in 200..299) {
            throw NotificationDeliveryException(
                "FCM v1 delivery rejected with HTTP ${response.statusCode()}",
                statusCode = response.statusCode(),
            )
        }
        val bodyText = String(response.body(), StandardCharsets.UTF_8)
        val remoteMessageId = extractJsonStringField(bodyText, "name")
        return NotificationDeliveryResult(
            transport = "fcm-v1",
            statusCode = response.statusCode(),
            remoteMessageId = remoteMessageId,
        )
    }

    private fun executeSend(sendUri: URI, accessToken: String, bodyJson: String): HttpResponse<ByteArray> {
        val request = HttpRequest.newBuilder(sendUri)
            .timeout(config.requestTimeout)
            .header("Authorization", "Bearer $accessToken")
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(bodyJson, StandardCharsets.UTF_8))
            .build()
        val response = try {
            TransportSecurity.sendWithTotalDeadline(httpClient, request, config.requestTimeout)
        } catch (ex: Exception) {
            val oversized = TransportSecurity.findCause<TransportSecurity.NotificationResponseTooLargeException>(ex)
            if (oversized != null) {
                throw NotificationDeliveryException("FCM v1 response too large", cause = oversized)
            }
            val timedOut = TransportSecurity.timeoutMessage("FCM v1 delivery", ex)
            if (timedOut != null) {
                throw NotificationDeliveryException(timedOut, cause = ex)
            }
            throw NotificationDeliveryException("FCM v1 delivery transport failure", cause = ex)
        }
        TransportSecurity.assertTls13Response("FCM v1", response)
        return response
    }
}

/**
 * Configuration for Apple Push Notification service (APNs) HTTP/2 provider-token transport.
 */
data class ApnsConfig(
    val teamId: String,
    val keyId: String,
    val bundleTopic: String,
    val signingKey: ECPrivateKey,
    val apnsEndpointBase: URI = URI.create("https://api.push.apple.com"),
    val sslContext: SSLContext? = null,
    val clock: Clock = Clock.systemUTC(),
    val requestTimeout: Duration = Duration.ofSeconds(10),
    val allowLoopbackForTest: Boolean = false,
) {
    init {
        require(teamId.matches(Regex("^[A-Z0-9]{10}$"))) {
            "APNs teamId must be a 10-character uppercase alphanumeric Apple Team ID"
        }
        require(keyId.matches(Regex("^[A-Z0-9]{10}$"))) {
            "APNs keyId must be a 10-character uppercase alphanumeric Apple Key ID"
        }
        require(bundleTopic.isNotBlank() && !bundleTopic.any { it.isWhitespace() }) {
            "APNs bundleTopic must be non-blank without whitespace"
        }
        require(isExactNistP256(signingKey.params)) {
            "APNs signingKey must use exact NIST P-256 (secp256r1) curve"
        }
        TransportSecurity.requireHttpsUri("APNs apnsEndpointBase", apnsEndpointBase, allowLoopbackForTest, requireDnsResolution = false)
    }

    override fun toString(): String =
        "ApnsConfig(teamId='$teamId', keyId='$keyId', bundleTopic='$bundleTopic', " +
            "signingKey=[REDACTED], apnsEndpointBase=$apnsEndpointBase, " +
            "requestTimeout=$requestTimeout, allowLoopbackForTest=$allowLoopbackForTest)"
}

/**
 * Real APNs HTTP/2 sender using ES256 Provider Token JWTs over TLS 1.3 with ~45-minute JWT caching.
 */
class ApnsHttp2Sender(
    private val config: ApnsConfig,
) : AutoCloseable {
    companion object {
        private val deviceTokenHexRegex = Regex("^[0-9a-fA-F]{64,256}$")
        private val PROVIDER_JWT_TTL: Duration = Duration.ofMinutes(45)
    }

    internal val httpClient: HttpClient = TransportSecurity.createTls13HttpClient(
        sslContext = config.sslContext,
        version = HttpClient.Version.HTTP_2,
        connectTimeout = config.requestTimeout,
    )

    private val jwtLock = Any()
    private var cachedProviderJwt: String? = null
    private var cachedProviderJwtIssuedAt: Instant = Instant.EPOCH

    override fun close() {
        httpClient.close()
    }

    fun buildProviderTokenJwt(now: Instant = config.clock.instant()): String {
        val headerJson = "{\"alg\":\"ES256\",\"kid\":\"${escapeJson(config.keyId)}\"}"
        val claimsJson = "{\"iss\":\"${escapeJson(config.teamId)}\",\"iat\":${now.epochSecond}}"
        val signingInput = "${base64UrlEncode(headerJson.toByteArray(StandardCharsets.UTF_8))}." +
            base64UrlEncode(claimsJson.toByteArray(StandardCharsets.UTF_8))
        // RFC 7518 Section 3.4: ES256 requires raw IEEE P1363 (r || s) 64-byte signature format.
        val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
        signer.initSign(config.signingKey)
        signer.update(signingInput.toByteArray(StandardCharsets.US_ASCII))
        val signatureBytes = signer.sign()
        return "$signingInput.${base64UrlEncode(signatureBytes)}"
    }

    private fun getOrRefreshProviderJwt(): String {
        val now = config.clock.instant()
        synchronized(jwtLock) {
            val current = cachedProviderJwt
            if (current != null &&
                !now.isBefore(cachedProviderJwtIssuedAt) &&
                now.isBefore(cachedProviderJwtIssuedAt.plus(PROVIDER_JWT_TTL))
            ) {
                return current
            }
            val fresh = buildProviderTokenJwt(now)
            cachedProviderJwt = fresh
            cachedProviderJwtIssuedAt = now
            return fresh
        }
    }

    fun send(deviceTokenHex: String, payload: PrivacySafePayload): NotificationDeliveryResult {
        PrivacyGuard.validatePayload(payload)
        require(deviceTokenHexRegex.matches(deviceTokenHex)) {
            "APNs deviceTokenHex must be a valid 64..256-character hex token"
        }

        val providerJwt = getOrRefreshProviderJwt()
        val base = config.apnsEndpointBase.toString().trimEnd('/')
        val sendUri = TransportSecurity.requireHttpsUri(
            "APNs send URI",
            URI.create("$base/3/device/$deviceTokenHex"),
            allowLoopbackForTest = config.allowLoopbackForTest,
            requireDnsResolution = true,
        )
        val apnsId = UUID.randomUUID().toString()
        // Silent background push with strictly zero PII.
        val bodyJson = buildString {
            append("{\"aps\":{\"content-available\":1},\"bgow\":")
            append(payload.toCanonicalJson())
            append('}')
        }
        val request = HttpRequest.newBuilder(sendUri)
            .timeout(config.requestTimeout)
            .version(HttpClient.Version.HTTP_2)
            .header("authorization", "bearer $providerJwt")
            .header("apns-topic", config.bundleTopic)
            .header("apns-push-type", "background")
            .header("apns-priority", "5")
            .header("apns-id", apnsId)
            .header("content-type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(bodyJson, StandardCharsets.UTF_8))
            .build()
        val response = try {
            TransportSecurity.sendWithTotalDeadline(httpClient, request, config.requestTimeout)
        } catch (ex: Exception) {
            val oversized = TransportSecurity.findCause<TransportSecurity.NotificationResponseTooLargeException>(ex)
            if (oversized != null) {
                throw NotificationDeliveryException("APNs HTTP/2 response too large", cause = oversized)
            }
            val timedOut = TransportSecurity.timeoutMessage("APNs HTTP/2 delivery", ex)
            if (timedOut != null) {
                throw NotificationDeliveryException(timedOut, cause = ex)
            }
            throw NotificationDeliveryException("APNs HTTP/2 delivery transport failure", cause = ex)
        }
        TransportSecurity.assertTls13Response("APNs HTTP/2", response)
        if (response.statusCode() !in 200..299) {
            throw NotificationDeliveryException(
                "APNs HTTP/2 delivery rejected with HTTP ${response.statusCode()}",
                statusCode = response.statusCode(),
            )
        }
        val echoedApnsId = response.headers().firstValue("apns-id").orElse(apnsId)
        return NotificationDeliveryResult(
            transport = "apns-http2",
            statusCode = response.statusCode(),
            remoteMessageId = echoedApnsId,
        )
    }
}

/**
 * HMAC-SHA256 webhook signing and constant-time verification helper.
 */
object WebhookSignature {
    const val HEADER_TIMESTAMP = "X-BGOW-Timestamp"
    const val HEADER_SIGNATURE = "X-BGOW-Signature-256"
    const val SIGNATURE_PREFIX = "sha256="
    const val MIN_SECRET_BYTES = 32
    const val DEFAULT_MAX_SKEW_SECONDS = 300L

    fun sign(secret: ByteArray, timestampEpochSeconds: Long, body: ByteArray): String {
        require(secret.size >= MIN_SECRET_BYTES) {
            "Webhook HMAC secret must be at least $MIN_SECRET_BYTES bytes"
        }
        val digest = computeHmac(secret, timestampEpochSeconds, body)
        return SIGNATURE_PREFIX + bytesToHex(digest)
    }

    fun verify(
        secret: ByteArray,
        timestampEpochSeconds: Long,
        body: ByteArray,
        signatureHeader: String,
        now: Instant = Instant.now(),
        maxSkewSeconds: Long = DEFAULT_MAX_SKEW_SECONDS,
    ): Boolean {
        if (secret.size < MIN_SECRET_BYTES) return false
        if (maxSkewSeconds < 0L) return false
        val nowSec = now.epochSecond
        val minAllowed = if (nowSec < Long.MIN_VALUE + maxSkewSeconds) Long.MIN_VALUE else nowSec - maxSkewSeconds
        val maxAllowed = if (nowSec > Long.MAX_VALUE - maxSkewSeconds) Long.MAX_VALUE else nowSec + maxSkewSeconds
        if (timestampEpochSeconds < minAllowed || timestampEpochSeconds > maxAllowed) return false
        if (!signatureHeader.startsWith(SIGNATURE_PREFIX)) return false
        val providedHex = signatureHeader.removePrefix(SIGNATURE_PREFIX)
        if (providedHex.length != 64) return false
        val providedBytes = hexToBytesOrNull(providedHex) ?: return false
        val expectedBytes = computeHmac(secret, timestampEpochSeconds, body)
        return MessageDigest.isEqual(expectedBytes, providedBytes)
    }

    private fun computeHmac(secret: ByteArray, timestampEpochSeconds: Long, body: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        mac.update("$timestampEpochSeconds.".toByteArray(StandardCharsets.UTF_8))
        mac.update(body)
        return mac.doFinal()
    }
}

/**
 * Configuration for HMAC-SHA256 signed HTTPS webhooks over TLS 1.3.
 */
class SignedWebhookConfig(
    val endpoint: URI,
    hmacSecret: ByteArray,
    val sslContext: SSLContext? = null,
    val clock: Clock = Clock.systemUTC(),
    val requestTimeout: Duration = Duration.ofSeconds(10),
    val allowLoopbackForTest: Boolean = false,
) {
    private val secretCopy: ByteArray = hmacSecret.copyOf()

    init {
        TransportSecurity.requireHttpsUri("Webhook endpoint", endpoint, allowLoopbackForTest, requireDnsResolution = false)
        require(secretCopy.size >= WebhookSignature.MIN_SECRET_BYTES) {
            "Webhook HMAC secret must be at least ${WebhookSignature.MIN_SECRET_BYTES} bytes"
        }
    }

    internal fun secretBytes(): ByteArray = secretCopy.copyOf()

    override fun toString(): String =
        "SignedWebhookConfig(endpoint=$endpoint, hmacSecret=[REDACTED], " +
            "requestTimeout=$requestTimeout, allowLoopbackForTest=$allowLoopbackForTest)"
}

/**
 * Sends privacy-safe events to a relying-party or backend webhook over TLS 1.3 with HMAC-SHA256 signatures.
 */
class SignedWebhookSender(
    private val config: SignedWebhookConfig,
) : AutoCloseable {
    private val httpClient: HttpClient = TransportSecurity.createTls13HttpClient(
        sslContext = config.sslContext,
        version = HttpClient.Version.HTTP_2,
        connectTimeout = config.requestTimeout,
    )

    override fun close() {
        httpClient.close()
    }

    fun send(payload: PrivacySafePayload): NotificationDeliveryResult {
        PrivacyGuard.validatePayload(payload)
        TransportSecurity.requireHttpsUri(
            "Webhook endpoint",
            config.endpoint,
            allowLoopbackForTest = config.allowLoopbackForTest,
            requireDnsResolution = true,
        )
        val bodyBytes = payload.toCanonicalJson().toByteArray(StandardCharsets.UTF_8)
        val timestamp = config.clock.instant().epochSecond
        val signatureHeader = WebhookSignature.sign(config.secretBytes(), timestamp, bodyBytes)
        val request = HttpRequest.newBuilder(config.endpoint)
            .timeout(config.requestTimeout)
            .header("Content-Type", "application/json; charset=utf-8")
            .header(WebhookSignature.HEADER_TIMESTAMP, timestamp.toString())
            .header(WebhookSignature.HEADER_SIGNATURE, signatureHeader)
            .POST(HttpRequest.BodyPublishers.ofByteArray(bodyBytes))
            .build()
        val response = try {
            TransportSecurity.sendWithTotalDeadline(httpClient, request, config.requestTimeout)
        } catch (ex: Exception) {
            val oversized = TransportSecurity.findCause<TransportSecurity.NotificationResponseTooLargeException>(ex)
            if (oversized != null) {
                throw NotificationDeliveryException("Signed webhook response too large", cause = oversized)
            }
            val timedOut = TransportSecurity.timeoutMessage("Signed webhook delivery", ex)
            if (timedOut != null) {
                throw NotificationDeliveryException(timedOut, cause = ex)
            }
            throw NotificationDeliveryException("Signed webhook delivery transport failure", cause = ex)
        }
        TransportSecurity.assertTls13Response("Signed webhook", response)
        if (response.statusCode() !in 200..299) {
            throw NotificationDeliveryException(
                "Signed webhook delivery rejected with HTTP ${response.statusCode()}",
                statusCode = response.statusCode(),
            )
        }
        val deliveryId = response.headers().firstValue("X-BGOW-Delivery-Id").orElse(payload.eventId)
        return NotificationDeliveryResult(
            transport = "signed-webhook",
            statusCode = response.statusCode(),
            remoteMessageId = deliveryId,
        )
    }
}

/**
 * Unified privacy-preserving notification adapter dispatching across FCM HTTP v1, APNs HTTP/2, and Signed Webhooks.
 */
class NotificationAdapter(
    private val fcmSender: FcmV1Sender? = null,
    private val apnsSender: ApnsHttp2Sender? = null,
    private val webhookSender: SignedWebhookSender? = null,
) : AutoCloseable {
    override fun close() {
        fcmSender?.close()
        apnsSender?.close()
        webhookSender?.close()
    }

    fun dispatch(target: NotificationTarget, payload: PrivacySafePayload): NotificationDeliveryResult {
        PrivacyGuard.validatePayload(payload)
        return when (target) {
            is NotificationTarget.FcmDevice -> {
                val sender = fcmSender
                    ?: throw NotificationDeliveryException("FCM HTTP v1 transport is not configured")
                sender.send(target.registrationToken, payload)
            }
            is NotificationTarget.ApnsDevice -> {
                val sender = apnsSender
                    ?: throw NotificationDeliveryException("APNs HTTP/2 transport is not configured")
                sender.send(target.deviceTokenHex, payload)
            }
            NotificationTarget.SignedWebhook -> {
                val sender = webhookSender
                    ?: throw NotificationDeliveryException("Signed webhook transport is not configured")
                sender.send(payload)
            }
        }
    }
}
