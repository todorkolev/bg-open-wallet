package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CanonicalJson
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.JsonArray
import bg.openwallet.androidwallet.JsonNumber
import bg.openwallet.androidwallet.JsonObject
import bg.openwallet.androidwallet.JsonString
import bg.openwallet.androidwallet.JsonValue
import bg.openwallet.androidwallet.X509Certificates
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/** A Token Status List could not be fetched or authenticated; the checker reports `UNKNOWN`. */
class StatusListRejected(message: String, cause: Throwable? = null) : IllegalArgumentException(message, cause)

/** Transport for Status List Tokens. Implementations must enforce [maxBytes] and the total [timeout]. */
fun interface StatusListFetcher {
    fun fetch(uri: URI, maxBytes: Int, timeout: Duration): ByteArray
}

/**
 * HTTPS-only Status List Token fetcher: no redirects, no caches, `Accept: application/statuslist+jwt`,
 * a hard byte cap and a total wall-clock deadline enforced by a watchdog that aborts the connection
 * (so a slow-drip server cannot extend the exchange by trickling bytes under the read timeout).
 */
class HttpsStatusListFetcher(
    private val socketFactory: SSLSocketFactory? = null,
    private val hostnameVerifier: HostnameVerifier? = null,
    private val acceptedMediaTypes: Set<String> = setOf(STATUS_LIST_JWT_TYPE),
) : StatusListFetcher {
    init {
        require(acceptedMediaTypes.isNotEmpty())
    }

    override fun fetch(uri: URI, maxBytes: Int, timeout: Duration): ByteArray {
        if (uri.scheme != "https" || uri.host.isNullOrEmpty() || uri.userInfo != null) {
            throw StatusListRejected("Status list URI must be an HTTPS URL")
        }
        require(maxBytes > 0 && !timeout.isNegative && !timeout.isZero)
        val deadlineNanos = System.nanoTime() + timeout.toNanos()
        val connection = uri.toURL().openConnection() as? HttpsURLConnection
            ?: throw StatusListRejected("Status list URI did not open a TLS connection")
        socketFactory?.let { connection.sslSocketFactory = it }
        hostnameVerifier?.let { connection.hostnameVerifier = it }
        val budgetMs = timeout.toMillis().coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.connectTimeout = budgetMs
        connection.readTimeout = budgetMs
        connection.requestMethod = "GET"
        connection.setRequestProperty("Accept", acceptedMediaTypes.joinToString(", "))
        val watchdog = WATCHDOG.schedule({ connection.disconnect() }, timeout.toNanos(), TimeUnit.NANOSECONDS)
        try {
            val code = connection.responseCode
            if (code != HttpURLConnection.HTTP_OK) throw StatusListRejected("Status list endpoint returned HTTP $code")
            val type = connection.contentType?.substringBefore(';')?.trim()?.lowercase()
            if (type !in acceptedMediaTypes) throw StatusListRejected("Unexpected status list media type")
            if (connection.contentLengthLong > maxBytes) throw StatusListRejected("Status list exceeds the size limit")
            connection.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    if (System.nanoTime() - deadlineNanos >= 0) throw StatusListRejected("Status list fetch deadline exceeded")
                    val n = input.read(buffer)
                    if (n < 0) break
                    out.write(buffer, 0, n)
                    if (out.size() > maxBytes) throw StatusListRejected("Status list exceeds the size limit")
                }
                if (System.nanoTime() - deadlineNanos >= 0) throw StatusListRejected("Status list fetch deadline exceeded")
                return out.toByteArray()
            }
        } catch (error: IOException) {
            throw StatusListRejected("Status list fetch failed", error)
        } finally {
            watchdog.cancel(false)
            connection.disconnect()
        }
    }

    private companion object {
        val WATCHDOG: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "status-list-deadline").apply { isDaemon = true }
        }
    }
}

/**
 * Status-list freshness budgets, kept apart on purpose: the proof-of-age profile asks verifiers to
 * refresh every [POA_REFRESH_TTL], while an offline verdict may rely on an authenticated snapshot for
 * at most [MAX_OFFLINE_AGE] (and is then reported as LOW assurance).
 */
object StatusListFreshness {
    val POA_REFRESH_TTL: Duration = Duration.ofSeconds(900)
    val POA_TOKEN_LIFETIME: Duration = Duration.ofDays(31)
    val MAX_OFFLINE_AGE: Duration = Duration.ofHours(24)
}

/** An authenticated status list together with its refresh deadline and offline admissibility bound. */
class VerifiedStatusList internal constructor(
    val uri: String,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val cacheUntil: Instant,
    val admissibleUntil: Instant,
    internal val evidence: TokenStatusListEvidence,
)

/**
 * IETF Token Status List (`statuslist+jwt`) verifier. The token must be an ES256 compact JWS whose
 * `x5c` signer chains to the IACA that authenticated the credential's issuer signature, whose
 * `sub` equals the MSO-referenced URI, which is inside its `iat`/`exp` window and whose `ttl` (when
 * present) bounds how long it may be cached. The `status_list.lst` bitstring is zlib-inflated with a
 * size cap by [TokenStatusListEvidence].
 */
class TokenStatusListVerifier(
    private val maxClockSkew: Duration = Duration.ofMinutes(5),
    private val maxCacheLifetime: Duration = StatusListFreshness.MAX_OFFLINE_AGE,
) {
    fun verify(token: ByteArray, expectedUri: String, now: Instant, issuingIaca: X509Certificate): VerifiedStatusList = try {
        verifyStrict(token, expectedUri, now, listOf(issuingIaca), null)
    } catch (error: StatusListRejected) {
        throw error
    } catch (error: Exception) {
        throw StatusListRejected("Status list token rejected: ${error.message}", error)
    }

    fun verifyPoa(token: ByteArray, expectedUri: String, now: Instant, trust: PoaVerifierTrust): VerifiedStatusList = try {
        verifyStrict(token, expectedUri, now, trust.statusRoots, trust)
    } catch (error: Exception) {
        throw StatusListRejected("Proof-of-age status list rejected", error)
    }

    private fun verifyStrict(
        token: ByteArray, expectedUri: String, now: Instant, roots: List<X509Certificate>, poa: PoaVerifierTrust?,
    ): VerifiedStatusList {
        require(token.isNotEmpty() && token.size <= MAX_TOKEN_BYTES) { "token size out of bounds" }
        require(token.all { it in 0x21..0x7e }) { "token is not a compact JWS" }
        val text = String(token, Charsets.US_ASCII)
        val parts = text.split('.')
        require(parts.size == 3 && parts.all { it.isNotEmpty() && BASE64URL.matches(it) }) { "token is not a compact JWS" }
        val url = Base64.getUrlDecoder()
        val urlEncoder = Base64.getUrlEncoder().withoutPadding()
        val headerBytes = url.decode(parts[0]).also { require(urlEncoder.encodeToString(it) == parts[0]) { "non-canonical header base64url" } }
        val payloadBytes = url.decode(parts[1]).also { require(urlEncoder.encodeToString(it) == parts[1]) { "non-canonical payload base64url" } }
        val signature = url.decode(parts[2]).also { require(urlEncoder.encodeToString(it) == parts[2]) { "non-canonical signature base64url" } }
        val header = CanonicalJson.parseCanonical(headerBytes, "status list header").obj("header")
        require(header.string("alg") == "ES256") { "status list must be ES256" }
        require(header.string("typ") == STATUS_LIST_JWT_TYP) { "unexpected status list typ" }
        require(header.values["crit"] == null) { "critical header parameters are not supported" }
        require(header.values["jwk"] == null && header.values["jku"] == null && header.values["x5u"] == null) {
            "embedded or remote JWS key parameters are prohibited"
        }
        val x5c = (header.values["x5c"] as? JsonArray)?.values ?: throw IllegalArgumentException("status list missing x5c")
        require(x5c.size == 1) { "x5c must contain exactly one direct-leaf certificate" }
        val chain = x5c.map { entry ->
            val raw = (entry as? JsonString)?.value ?: throw IllegalArgumentException("x5c entry")
            val der = Base64.getDecoder().decode(raw)
            require(Base64.getEncoder().encodeToString(der) == raw) { "non-canonical x5c base64" }
            X509Certificates.parse(der).also { require(it.encoded.contentEquals(der)) { "non-canonical x5c certificate" } }
        }
        val signer = Iso18013DeviceResponseVerifier.validateSignerChain(chain, roots, now).first
        val signingInput = (parts[0] + "." + parts[1]).toByteArray(Charsets.US_ASCII)
        require(signature.size == 64) { "ES256 signature must be 64 bytes" }
        require(EcdsaP1363.verify(signer.publicKey, signingInput, signature)) { "status list signature is invalid" }

        val payload = CanonicalJson.parseResponse(payloadBytes, "status list payload").obj("payload")
        require(payload.string("sub") == expectedUri) { "status list subject does not match the MSO reference" }
        val iat = Instant.ofEpochSecond(payload.long("iat"))
        val exp = Instant.ofEpochSecond(payload.long("exp"))
        require(iat.isBefore(exp)) { "status list validity window is empty" }
        require(!iat.isAfter(now.plus(maxClockSkew))) { "status list issued in the future" }
        require(now.isBefore(exp)) { "status list has expired" }
        val ttl = payload.values["ttl"]?.let { value ->
            val seconds = (value as? JsonNumber)?.value ?: throw IllegalArgumentException("ttl must be a number")
            require(seconds > 0) { "ttl must be positive" }
            Duration.ofSeconds(seconds)
        }
        val statusList = payload.values["status_list"].obj("status_list")
        val bits = statusList.long("bits")
        require(bits in setOf(1L, 2L, 4L, 8L)) { "status list bits must be 1, 2, 4 or 8" }
        if (poa != null) {
            require(header.values.keys == setOf("alg", "kid", "typ", "x5c") && signer.extendedKeyUsage == null)
            require(chain.none { cert -> roots.any { it.encoded.contentEquals(cert.encoded) } })
            require(payload.values.keys == setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id"))
            require(payload.string("profile_id") == PoaVerifierTrust.PROFILE && payload.string("run_id") == poa.runId)
            require(payload.string("iss") == poa.statusIssuer && expectedUri.matches(
                Regex(Regex.escape("${poa.statusIssuer}/poa/v1/${poa.runId}/list-") + "[1-9][0-9]*"),
            ))
            require(bits == 1L && ttl == StatusListFreshness.POA_REFRESH_TTL && exp == iat.plus(StatusListFreshness.POA_TOKEN_LIFETIME))
            poa.requireSigner(PoaVerifierTrust.STATUS_SIGNER, header.string("kid"), signer, iat)
        }
        val lst = statusList.string("lst")
        require(BASE64URL.matches(lst)) { "status list lst must be base64url" }
        val compressedList = url.decode(lst)
        require(urlEncoder.encodeToString(compressedList) == lst) {
            "status list lst is not canonical unpadded base64url"
        }
        val admissibleUntil = minOf(exp, iat.plus(maxCacheLifetime))
        require(now.isBefore(admissibleUntil)) { "status list freshness window has elapsed" }
        val evidence = TokenStatusListEvidence(
            uri = expectedUri,
            bits = bits.toInt(),
            compressedList = compressedList,
            issuedAt = iat.minus(maxClockSkew),
            expiresAt = admissibleUntil,
            exactInflatedBytes = if (poa == null) null else 2_048,
        )
        val cacheUntil = listOfNotNull(admissibleUntil, ttl?.let(iat::plus)).min()
        return VerifiedStatusList(expectedUri, iat, exp, cacheUntil, admissibleUntil, evidence)
    }

    private fun JsonValue?.obj(label: String): JsonObject =
        this as? JsonObject ?: throw IllegalArgumentException("$label must be a JSON object")

    private fun JsonObject.string(name: String): String =
        (values[name] as? JsonString)?.value ?: throw IllegalArgumentException("missing string $name")

    private fun JsonObject.long(name: String): Long =
        (values[name] as? JsonNumber)?.value ?: throw IllegalArgumentException("missing number $name")

    private companion object {
        const val MAX_TOKEN_BYTES = 1 shl 20
        val BASE64URL = Regex("^[A-Za-z0-9_-]+$")
    }
}

/**
 * Network [CredentialStatusChecker] for callers with HTTPS access: resolves the MSO `status_list.uri` over TLS, authenticates
 * the Status List Token with [verifier] and caches it until `min(exp, iat + ttl)`. Every failure —
 * transport, size, deadline, signature, chain, subject or freshness — yields `UNKNOWN`, which the
 * response verifier turns into a fail-closed refusal.
 *
 * Fetching performs network I/O; callers must invoke [status] off the main thread.
 */
class HttpTokenStatusListChecker(
    private val verifier: TokenStatusListVerifier,
    private val fetcher: StatusListFetcher = HttpsStatusListFetcher(),
    private val fetchTimeout: Duration = Duration.ofSeconds(10),
    private val maxTokenBytes: Int = 1 shl 20,
    private val maxCachedLists: Int = 32,
) : CredentialStatusChecker {
    private data class CacheKey(val uri: String, val issuingIaca: X509Certificate)

    private val cache = object : LinkedHashMap<CacheKey, VerifiedStatusList>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<CacheKey, VerifiedStatusList>): Boolean =
            size > maxCachedLists
    }

    override fun status(reference: MsoStatusReference, now: Instant, issuingIaca: X509Certificate): CredentialStatus {
        val uri = runCatching { URI(reference.uri) }.getOrNull()
        if (uri == null || uri.scheme != "https" || uri.host.isNullOrEmpty() || uri.fragment != null) return CredentialStatus.UNKNOWN
        val key = CacheKey(reference.uri, issuingIaca)
        val list = cached(key, now) ?: try {
            val token = fetcher.fetch(uri, maxTokenBytes, fetchTimeout)
            verifier.verify(token, reference.uri, now, issuingIaca).also { verified ->
                synchronized(cache) { cache[key] = verified }
            }
        } catch (_: Exception) {
            return CredentialStatus.UNKNOWN
        }
        return list.evidence.status(reference, now)
    }

    private fun cached(key: CacheKey, now: Instant): VerifiedStatusList? = synchronized(cache) {
        val entry = cache[key] ?: return@synchronized null
        if (now.isBefore(entry.cacheUntil) && !now.isBefore(entry.issuedAt.minusSeconds(300))) entry
        else {
            cache.remove(key)
            null
        }
    }

    internal fun cachedListCount(): Int = synchronized(cache) { cache.size }
}

internal const val STATUS_LIST_JWT_TYP = "statuslist+jwt"
internal const val STATUS_LIST_JWT_TYPE = "application/statuslist+jwt"
