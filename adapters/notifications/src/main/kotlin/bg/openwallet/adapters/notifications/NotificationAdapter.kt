package bg.openwallet.adapters.notifications

import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import kotlin.math.abs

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
    private val tenDigitPersonalIdRegex = Regex("(?<!\\d)\\d{10}(?!\\d)")
    private val segmentedPersonalIdRegex = Regex("\\b\\d{2}[-.\\s]\\d{2}[-.\\s]\\d{2}[-.\\s]\\d{4}\\b")
    private val emailRegex = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
    private val cyrillicRegex = Regex("\\p{IsCyrillic}")
    private val whitespaceRegex = Regex("\\s")
    private val humanNameRegex = Regex("^[A-Z][a-z]+([\\s._-][A-Z][a-z]+)+$")
    private val forbiddenPiiFragments = listOf(
        "egn",
        "lnch",
        "passport",
        "fullname",
        "full_name",
        "given_name",
        "family_name",
        "birthdate",
        "birth_date",
        "email",
        "phone",
        "address",
        "citizen",
    )

    fun validateOpaqueIdentifier(fieldName: String, value: String) {
        if (value.isBlank()) {
            throw PrivacyPolicyViolationException("$fieldName must not be blank")
        }
        assertNoPiiPatterns(fieldName, value)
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
        if (tenDigitPersonalIdRegex.containsMatchIn(value) || segmentedPersonalIdRegex.containsMatchIn(value)) {
            throw PrivacyPolicyViolationException("$fieldName contains a 10-digit EGN/LNCh personal identifier pattern (PII forbidden)")
        }
        if (humanNameRegex.matches(value)) {
            throw PrivacyPolicyViolationException("$fieldName matches a free-form personal name pattern (PII forbidden)")
        }
        val lowered = value.lowercase()
        for (fragment in forbiddenPiiFragments) {
            if (lowered.contains(fragment)) {
                throw PrivacyPolicyViolationException("$fieldName contains forbidden PII marker '$fragment'")
            }
        }
    }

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
    data class FcmDevice(val registrationToken: String) : NotificationTarget
    data class ApnsDevice(val deviceTokenHex: String) : NotificationTarget
    data object SignedWebhook : NotificationTarget
}

internal object TransportSecurity {
    fun requireHttpsUri(label: String, uri: URI): URI {
        val scheme = uri.scheme?.lowercase()
        if (scheme != "https") {
            throw NotificationTransportSecurityException("$label must use https:// scheme, got '${uri.scheme ?: "<none>"}'")
        }
        if (uri.host.isNullOrBlank()) {
            throw NotificationTransportSecurityException("$label must specify a non-blank host")
        }
        if (uri.userInfo != null) {
            throw NotificationTransportSecurityException("$label must not embed userInfo credentials in URI")
        }
        return uri
    }

    fun createTls13HttpClient(
        sslContext: SSLContext?,
        version: HttpClient.Version,
        connectTimeout: Duration,
    ): HttpClient {
        val sslParameters = SSLParameters().apply {
            protocols = arrayOf("TLSv1.3")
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
}

internal fun base64UrlEncode(bytes: ByteArray): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

internal fun escapeJson(value: String): String {
    val sb = StringBuilder(value.length)
    for (ch in value) {
        when (ch) {
            '\\' -> sb.append("\\\\")
            '"' -> sb.append("\\\"")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> sb.append(ch)
        }
    }
    return sb.toString()
}

internal fun extractJsonStringField(json: String, fieldName: String): String? {
    val pattern = Regex("\"${Regex.escape(fieldName)}\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"")
    val raw = pattern.find(json)?.groupValues?.get(1) ?: return null
    return raw.replace("\\\"", "\"").replace("\\\\", "\\")
}

internal fun extractJsonLongField(json: String, fieldName: String): Long? {
    val pattern = Regex("\"${Regex.escape(fieldName)}\"\\s*:\\s*(\\d+)")
    return pattern.find(json)?.groupValues?.get(1)?.toLongOrNull()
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
) {
    init {
        require(projectId.matches(Regex("^[a-z0-9][a-z0-9-]{2,62}$"))) {
            "FCM projectId must be a valid lowercase project identifier"
        }
        require(serviceAccountEmail.isNotBlank() && serviceAccountEmail.contains('@')) {
            "FCM serviceAccountEmail must be a valid service account email"
        }
        TransportSecurity.requireHttpsUri("FCM tokenEndpoint", tokenEndpoint)
        TransportSecurity.requireHttpsUri("FCM fcmEndpointBase", fcmEndpointBase)
    }
}

/**
 * Real FCM HTTP v1 sender using RS256 OAuth2 Service Account JWT assertion over TLS 1.3 HTTPS.
 */
class FcmV1Sender(
    private val config: FcmV1Config,
) {
    companion object {
        const val FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
        private const val JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
        private const val TOKEN_LIFETIME_SECONDS = 3600L
        private const val TOKEN_REFRESH_SKEW_SECONDS = 60L
    }

    private val httpClient: HttpClient = TransportSecurity.createTls13HttpClient(
        sslContext = config.sslContext,
        version = HttpClient.Version.HTTP_2,
        connectTimeout = config.requestTimeout,
    )

    private val tokenLock = Any()
    private var cachedAccessToken: String? = null
    private var cachedAccessTokenExpiry: Instant = Instant.EPOCH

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

    private fun obtainAccessToken(): String {
        val now = config.clock.instant()
        synchronized(tokenLock) {
            val current = cachedAccessToken
            if (current != null && now.isBefore(cachedAccessTokenExpiry.minusSeconds(TOKEN_REFRESH_SKEW_SECONDS))) {
                return current
            }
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
                httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
            } catch (ex: Exception) {
                throw NotificationDeliveryException("FCM OAuth2 token exchange transport failure", cause = ex)
            }
            if (response.statusCode() !in 200..299) {
                throw NotificationDeliveryException(
                    "FCM OAuth2 token exchange failed with HTTP ${response.statusCode()}",
                    statusCode = response.statusCode(),
                )
            }
            val accessToken = extractJsonStringField(response.body(), "access_token")
                ?.takeIf { it.isNotBlank() }
                ?: throw NotificationDeliveryException(
                    "FCM OAuth2 token response missing access_token",
                    statusCode = response.statusCode(),
                )
            val expiresIn = extractJsonLongField(response.body(), "expires_in") ?: TOKEN_LIFETIME_SECONDS
            cachedAccessToken = accessToken
            cachedAccessTokenExpiry = now.plusSeconds(expiresIn.coerceAtLeast(120L))
            return accessToken
        }
    }

    fun send(deviceRegistrationToken: String, payload: PrivacySafePayload): NotificationDeliveryResult {
        PrivacyGuard.validatePayload(payload)
        require(deviceRegistrationToken.isNotBlank() && !deviceRegistrationToken.any { it.isWhitespace() || it.isISOControl() }) {
            "FCM deviceRegistrationToken must be non-blank without whitespace or control characters"
        }

        val accessToken = obtainAccessToken()
        val base = config.fcmEndpointBase.toString().trimEnd('/')
        val sendUri = TransportSecurity.requireHttpsUri(
            "FCM send URI",
            URI.create("$base/v1/projects/${config.projectId}/messages:send"),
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
        val request = HttpRequest.newBuilder(sendUri)
            .timeout(config.requestTimeout)
            .header("Authorization", "Bearer $accessToken")
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(bodyJson, StandardCharsets.UTF_8))
            .build()
        val response = try {
            httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        } catch (ex: Exception) {
            throw NotificationDeliveryException("FCM v1 delivery transport failure", cause = ex)
        }
        if (response.statusCode() !in 200..299) {
            throw NotificationDeliveryException(
                "FCM v1 delivery rejected with HTTP ${response.statusCode()}",
                statusCode = response.statusCode(),
            )
        }
        val remoteMessageId = extractJsonStringField(response.body(), "name")
        return NotificationDeliveryResult(
            transport = "fcm-v1",
            statusCode = response.statusCode(),
            remoteMessageId = remoteMessageId,
        )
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
        TransportSecurity.requireHttpsUri("APNs apnsEndpointBase", apnsEndpointBase)
    }
}

/**
 * Real APNs HTTP/2 sender using ES256 Provider Token JWTs over TLS 1.3.
 */
class ApnsHttp2Sender(
    private val config: ApnsConfig,
) {
    companion object {
        private val deviceTokenHexRegex = Regex("^[0-9a-fA-F]{64,256}$")
    }

    internal val httpClient: HttpClient = TransportSecurity.createTls13HttpClient(
        sslContext = config.sslContext,
        version = HttpClient.Version.HTTP_2,
        connectTimeout = config.requestTimeout,
    )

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

    fun send(deviceTokenHex: String, payload: PrivacySafePayload): NotificationDeliveryResult {
        PrivacyGuard.validatePayload(payload)
        require(deviceTokenHexRegex.matches(deviceTokenHex)) {
            "APNs deviceTokenHex must be a valid 64..256-character hex token"
        }

        val providerJwt = buildProviderTokenJwt(config.clock.instant())
        val base = config.apnsEndpointBase.toString().trimEnd('/')
        val sendUri = TransportSecurity.requireHttpsUri(
            "APNs send URI",
            URI.create("$base/3/device/$deviceTokenHex"),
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
            httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        } catch (ex: Exception) {
            throw NotificationDeliveryException("APNs HTTP/2 delivery transport failure", cause = ex)
        }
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
        if (abs(now.epochSecond - timestampEpochSeconds) > maxSkewSeconds) return false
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
) {
    private val secretCopy: ByteArray = hmacSecret.copyOf()

    init {
        TransportSecurity.requireHttpsUri("Webhook endpoint", endpoint)
        require(secretCopy.size >= WebhookSignature.MIN_SECRET_BYTES) {
            "Webhook HMAC secret must be at least ${WebhookSignature.MIN_SECRET_BYTES} bytes"
        }
    }

    internal fun secretBytes(): ByteArray = secretCopy.copyOf()
}

/**
 * Sends privacy-safe events to a relying-party or backend webhook over TLS 1.3 with HMAC-SHA256 signatures.
 */
class SignedWebhookSender(
    private val config: SignedWebhookConfig,
) {
    private val httpClient: HttpClient = TransportSecurity.createTls13HttpClient(
        sslContext = config.sslContext,
        version = HttpClient.Version.HTTP_2,
        connectTimeout = config.requestTimeout,
    )

    fun send(payload: PrivacySafePayload): NotificationDeliveryResult {
        PrivacyGuard.validatePayload(payload)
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
            httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        } catch (ex: Exception) {
            throw NotificationDeliveryException("Signed webhook delivery transport failure", cause = ex)
        }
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
) {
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
