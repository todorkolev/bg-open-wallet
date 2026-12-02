package bg.openwallet.verifier

import bg.openwallet.portal.PortalProxy
import com.sun.net.httpserver.HttpExchange
import java.net.Inet6Address
import java.net.InetAddress
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private const val VERIFIER_HOST = "verifier.bg-open-wallet.test"
private const val MEMBERSHIP_HOST = "membership.rp.bg-open-wallet.test"
private const val PORTAL_COOKIE = "__Host-bgow-verifier"
private const val SESSION_SECONDS = 900L
private const val SESSION_RENEWAL_SECONDS = REQUEST_TTL_SECONDS + 15
private const val PID_USE_CASE_ID = "RP-SYN-EGOV-LOGIN"
private const val MDL_USE_CASE_ID = "RP-SYN-CAR-RENTAL-MDL"
private const val EHIC_USE_CASE_ID = "RP-SYN-EU-HEALTH-EHIC"
private const val CAPABILITIES_PATH = "/api/portal/capabilities"
private const val ASSISTED_START = "/api/portal/assisted/start"
private const val ASSISTED_COMPLETE = "/api/portal/assisted/complete"
private const val REQUESTS_PATH = "/api/portal/requests"
private const val SESSION_PATH = "/auth/portal/session"
private val FORWARDED_HEADERS = listOf("Forwarded", "X-Forwarded-Host", "X-Forwarded-For", "X-Forwarded-Proto")
private val OWNED_PATH = Regex("$REQUESTS_PATH/([A-Za-z0-9_-]{43})(/cancel)?")
private val TOKEN = Regex("[A-Za-z0-9_-]{43}")
private val PORTAL_INTENTS = mapOf(
    PID_USE_CASE_ID to PresentationIntent("ONLINE_OPENID4VP", ACTIVE_ROUTE_POLICIES.getValue("ONLINE_OPENID4VP").claims),
    "RP-SYN-DEMO-MEMBERSHIP-B" to PresentationIntent(AGE_PROOF_ROUTE, setOf("age_at_least_18")),
    "RP-SYN-DEMO-MEMBERSHIP-A" to PresentationIntent(BROWSER_INTERMEDIARY_ROUTE, setOf("given_name", "member")),
    MDL_USE_CASE_ID to PresentationIntent(MDL_CAR_RENTAL_ROUTE, setOf("driving_privileges", "document_number", "expiry_date")),
    EHIC_USE_CASE_ID to PresentationIntent(
        EHIC_HEALTH_ROUTE,
        setOf("personal_administrative_number", "document_number", "authentic_source", "ending_date"),
    ),
)

internal val PORTAL_USE_CASE_IDS: Set<String> get() = PORTAL_INTENTS.keys

internal fun configuredPortalUseCases(): Set<String> =
    System.getenv("BGOW_VERIFIER_PORTAL_USE_CASES")?.split(',')?.map(String::trim)?.filter(String::isNotEmpty)?.toSet()
        ?: setOf(PID_USE_CASE_ID)

/** The backend lock protects browser bindings and their matching verifier requests. */
internal class PortalSessions(key: ByteArray) {
    data class Session(
        val origin: String,
        val sourceDigest: String?,
        val csrf: String,
        val expiresAt: Instant,
        val requests: MutableMap<String, Instant> = mutableMapOf(),
        val assisted: MutableMap<String, Instant> = mutableMapOf(),
        val aggregateSourceDigests: List<String> = emptyList(),
    )

    val sessions = mutableMapOf<String, Session>()
    private val sourceKey = SecretKeySpec(key, "HmacSHA256")

    fun sourceDigest(source: String): String = Mac.getInstance("HmacSHA256").run {
        init(sourceKey)
        b64Url(doFinal(source.toByteArray(UTF_8)))
    }

    fun admitSource(address: String, now: Instant): Pair<String, List<String>>? {
        val peer = InetAddress.ofLiteral(address)
        val prefixes = if (peer is Inet6Address) listOf(64, 56, 48).map { bits ->
            val prefix = peer.address
            prefix.fill(0, bits / 8)
            "${InetAddress.getByAddress(prefix).hostAddress}/$bits"
        } else listOf(peer.hostAddress)
        val digests = prefixes.map(::sourceDigest)
        val activeLimits = listOf(64, 128, 256)
        val minuteLimits = listOf(16, 32, 128)
        val minuteCutoff = now.plusSeconds(SESSION_SECONDS - 60)
        if (sessions.size >= 4096 || digests.indices.any { tier ->
                var active = 0
                var recent = 0
                for (session in sessions.values) {
                    if (session.sourceDigest == null || digests[tier] == session.sourceDigest ||
                        digests[tier] in session.aggregateSourceDigests
                    ) {
                        active++
                        if (session.expiresAt > minuteCutoff) recent++
                    }
                }
                active >= activeLimits[tier] || recent >= minuteLimits[tier]
            }) return null
        return digests.first() to digests.drop(1)
    }

    fun purgeExpired(now: Instant): Boolean = sessions.values.removeIf { !now.isBefore(it.expiresAt) }

    fun snapshot() = sessions.mapValues { (_, session) ->
        mapOf(
            "origin" to session.origin, "sourceDigest" to session.sourceDigest, "csrf" to session.csrf,
            "expiresAt" to session.expiresAt.toString(),
            "aggregateSourceDigests" to session.aggregateSourceDigests,
            "requests" to session.requests.mapValues { it.value.toString() },
            "assisted" to session.assisted.mapValues { it.value.toString() },
        )
    }

    fun restore(saved: Map<String, Any?>, legacy: Boolean) {
        for (tokenDigest in saved.keys) {
            val data = saved.obj(tokenDigest)
            val expiry = data.instant("expiresAt")
            require(Regex("[a-f0-9]{64}").matches(tokenDigest) && TOKEN.matches(data.text("csrf")))
            val origin = data.text("origin")
            require(origin == "https://$VERIFIER_HOST" || origin == "https://$MEMBERSHIP_HOST")
            val sourceDigest = if (legacy) null else data.getValue("sourceDigest") as String?
            require(sourceDigest == null || TOKEN.matches(sourceDigest))
            fun expiries(key: String) = data.obj(key).mapValues { Instant.parse(it.value as String) }.toMutableMap()
            val aggregate = (data["aggregateSourceDigests"] as? List<*>)?.map {
                (it as String).also { digest -> require(TOKEN.matches(digest)) }
            }.orEmpty()
            require(aggregate.size in setOf(0, 2))
            sessions[tokenDigest] = Session(origin, sourceDigest, data.text("csrf"), expiry,
                expiries("requests"), expiries("assisted"), aggregate)
        }
    }
}

internal class VerifierPortalBff(
    private val backend: PresentationBackend,
    trustedProxyCidrs: List<String>,
    private val useCases: Set<String>,
) {
    private class Rejected(val status: Int, val code: String) : RuntimeException(code)
    private val proxy = PortalProxy(trustedProxyCidrs)
    private val entropy = SystemEntropy()
    private val state = backend.portalSessions
    init { require(useCases.isNotEmpty() && PORTAL_INTENTS.keys.containsAll(useCases)) }

    fun handles(path: String) = path.startsWith("/api/portal/") || path.startsWith("/auth/portal/")

    fun headers(exchange: HttpExchange) {
        exchange.responseHeaders.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        exchange.responseHeaders.set("X-Frame-Options", "DENY")
    }

    fun handle(exchange: HttpExchange) {
        try {
            if (exchange.requestURI.rawQuery != null) reject(400, "REQUEST_REJECTED")
            val peer = exchange.remoteAddress.address
            if (!proxy.isTrusted(peer) && FORWARDED_HEADERS.any { it in exchange.requestHeaders }) {
                reject(403, "HOST_REJECTED")
            }
            val client = proxy.client(peer) { exchange.requestHeaders[it] }
            val host = client.host.lowercase().removeSuffix(":443")
            if (host !in setOf(VERIFIER_HOST, MEMBERSHIP_HOST)) reject(403, "HOST_REJECTED")
            val origin = "https://$host"
            val originHeaders = exchange.requestHeaders["Origin"]
            if ((exchange.requestMethod != "GET" || originHeaders != null) && originHeaders != listOf(origin)) {
                reject(403, "ORIGIN_REJECTED")
            }
            backend.requirePortalState()
            route(exchange, origin, client.address)
        } catch (failure: Rejected) {
            send(exchange, failure.status, mapOf("error" to failure.code))
        } catch (failure: VerifierRefusal) {
            when (failure.code) {
                RefusalCode.RP_REVOKED -> send(exchange, 403, mapOf("state" to "RP_REVOKED"))
                RefusalCode.UNSUPPORTED_ROUTE, RefusalCode.UNSUPPORTED_IN_CURRENT_CONTEXT ->
                    send(exchange, 422, mapOf("state" to "UNSUPPORTED"))
                RefusalCode.REQUEST_EXPIRED, RefusalCode.RESULT_EXPIRED ->
                    send(exchange, 410, mapOf("state" to "EXPIRED"))
                RefusalCode.REQUEST_NOT_FOUND -> send(exchange, 404, mapOf("error" to "REQUEST_NOT_FOUND"))
                RefusalCode.REQUEST_TERMINAL, RefusalCode.RESULT_ALREADY_DELIVERED ->
                    send(exchange, 409, mapOf("error" to failure.code.name))
                else -> send(exchange, 400, mapOf("error" to failure.code.name))
            }
        } catch (_: IllegalArgumentException) {
            send(exchange, 400, mapOf("error" to "REQUEST_REJECTED"))
        }
    }

    private fun route(exchange: HttpExchange, origin: String, source: String) {
        val path = exchange.requestURI.rawPath
        val method = exchange.requestMethod
        if (path == CAPABILITIES_PATH) {
            if (method != "GET") reject(405, "METHOD_NOT_ALLOWED")
            return send(exchange, 200, mapOf("useCases" to useCases.sorted(), "assisted" to true))
        }
        if (path == SESSION_PATH) {
            if (method != "POST") reject(405, "METHOD_NOT_ALLOWED")
            require(exchange.requestBody.read() == -1)
            val (token, session) = session(exchange, origin, source, create = true)
            val remaining = session.expiresAt.epochSecond - backend.clock.instant().epochSecond
            exchange.responseHeaders.set("Set-Cookie", "$PORTAL_COOKIE=$token; Path=/; Max-Age=$remaining; HttpOnly; Secure; SameSite=Strict")
            return send(exchange, 200, mapOf("csrfToken" to session.csrf, "expiresAt" to session.expiresAt.toString()))
        }
        val owned = OWNED_PATH.matchEntire(path)
        if (path !in setOf(REQUESTS_PATH, ASSISTED_START, ASSISTED_COMPLETE) && owned == null) reject(404, "ROUTE_NOT_FOUND")
        val expected = if (owned != null && owned.groupValues[2].isEmpty()) "GET" else "POST"
        if (method != expected) reject(405, "METHOD_NOT_ALLOWED")
        val (_, session) = session(exchange, origin, source)
        val csrf = exchange.requestHeaders["X-CSRF-Token"]?.singleOrNull()?.takeIf(TOKEN::matches)
        if (csrf == null || !MessageDigest.isEqual(csrf.toByteArray(UTF_8), session.csrf.toByteArray(UTF_8))) {
            reject(403, "CSRF_REJECTED")
        }
        if (path == ASSISTED_START || path == ASSISTED_COMPLETE) return assisted(exchange, session, path)
        if (owned == null) return start(exchange, session)
        val id = owned.groupValues[1]
        val expiresAt = synchronized(backend) {
            val stored = session.requests[requestKey(id)] ?: return@synchronized null
            val resultExpiry = backend.pendingResultExpiresAt(id)
            if (resultExpiry != null && resultExpiry.isAfter(stored)) resultExpiry else stored
        } ?: reject(404, "REQUEST_NOT_FOUND")
        require(exchange.requestBody.read() == -1)
        if (!backend.clock.instant().isBefore(expiresAt)) {
            return send(exchange, 410, mapOf("requestId" to id, "state" to "EXPIRED"))
        }
        if (method == "POST") {
            backend.cancel(id)
            return send(exchange, 204)
        }
        val result = backend.takeResult(id)
        send(exchange, 200, result?.publicResponse() ?: mapOf("requestId" to id, "state" to "PENDING"))
    }

    private fun input(exchange: HttpExchange): Map<String, Any?> {
        require(exchange.requestHeaders["Content-Type"]?.singleOrNull() == "application/json")
        val body = exchange.requestBody.readNBytes(1025)
        return try {
            require(body.size in 1..1024)
            StrictJson.objectValue(body)
        } catch (_: Exception) {
            reject(400, "REQUEST_REJECTED")
        }
    }

    private fun assisted(exchange: HttpExchange, session: PortalSessions.Session, path: String) {
        val input = input(exchange)
        val now = backend.clock.instant()
        if (path == ASSISTED_START) {
            require(input.keys == setOf("useCaseId"))
            if (input["useCaseId"] !in useCases) throw VerifierRefusal(RefusalCode.UNSUPPORTED_ROUTE)
            val reference = b64Url(entropy.bytes(32))
            synchronized(backend) {
                session.assisted.values.removeIf { !now.isBefore(it) }
                if (session.assisted.size >= 32) reject(429, "REQUEST_LIMIT_REACHED")
                check(session.assisted.putIfAbsent(requestKey(reference), now.plusSeconds(REQUEST_TTL_SECONDS)) == null)
                backend.persistPortalState()
            }
            return send(exchange, 201, mapOf("reference" to reference))
        }
        require(input.keys == setOf("reference"))
        val reference = (input["reference"] as? String)?.takeIf(TOKEN::matches) ?: reject(400, "REQUEST_REJECTED")
        val expiry = synchronized(backend) {
            session.assisted.remove(requestKey(reference))?.also { backend.persistPortalState() }
        }
        if (expiry == null || !now.isBefore(expiry)) reject(410, "ASSISTED_REFERENCE_GONE")
        send(exchange, 200, mapOf("result" to "TEST_ONLY_ALTERNATIVE_COMPLETED"))
    }

    private fun start(exchange: HttpExchange, session: PortalSessions.Session) {
        val input = input(exchange)
        require(input.keys == setOf("useCaseId"))
        val useCaseId = input["useCaseId"] as? String ?: reject(400, "REQUEST_REJECTED")
        if (useCaseId !in useCases) throw VerifierRefusal(RefusalCode.UNSUPPORTED_ROUTE)
        val intent = PORTAL_INTENTS.getValue(useCaseId)
        if (intent.routeId == BROWSER_INTERMEDIARY_ROUTE && session.origin != "https://$MEMBERSHIP_HOST") {
            reject(403, "BROWSER_ORIGIN_MISMATCH")
        }
        val request = synchronized(backend) {
            val now = backend.clock.instant()
            if (session.requests.size >= 32) {
                session.requests.values.removeIf { !now.isBefore(it) }
                if (session.requests.size >= 32) reject(429, "REQUEST_LIMIT_REACHED")
            }
            if (!now.plusSeconds(REQUEST_TTL_SECONDS).isBefore(session.expiresAt)) {
                reject(401, "SESSION_EXPIRING")
            }
            backend.start(intent).also {
                session.requests[requestKey(it.requestId)] = it.expiresAt
                backend.persistPortalState()
            }
        }
        send(exchange, 201, mapOf(
            "requestId" to request.requestId, "channel" to request.channel,
            "engagement" to request.engagement, "expiresAt" to request.expiresAt.toString(), "state" to "PENDING",
        ))
    }

    private fun session(exchange: HttpExchange, origin: String, source: String, create: Boolean = false): Pair<String, PortalSessions.Session> = synchronized(backend) {
        val token = exchange.requestHeaders["Cookie"].orEmpty().flatMap { it.split(';') }
            .map(String::trim).filter { it.startsWith("$PORTAL_COOKIE=") }
            .singleOrNull()?.substringAfter('=')?.takeIf(TOKEN::matches)
        val now = backend.clock.instant()
        if (state.purgeExpired(now)) backend.markPortalSessionsDirty()
        val existing = token?.let { state.sessions[requestKey(it)] }?.takeIf { it.origin == origin }
        if (token != null && existing != null && (!create || now.plusSeconds(SESSION_RENEWAL_SECONDS).isBefore(existing.expiresAt))) {
            return token to existing
        }
        if (!create) reject(401, "SESSION_REJECTED")
        val (sourceDigest, aggregates) = state.admitSource(source, now) ?: reject(429, "SESSION_LIMIT_REACHED")
        val newToken = b64Url(entropy.bytes(32))
        val newSession = PortalSessions.Session(origin, sourceDigest, b64Url(entropy.bytes(32)),
            now.plusSeconds(SESSION_SECONDS), aggregateSourceDigests = aggregates)
        check(state.sessions.putIfAbsent(requestKey(newToken), newSession) == null)
        backend.markPortalSessionsDirty()
        return newToken to newSession
    }

    private fun requestKey(id: String) = sha256Hex(id.toByteArray(UTF_8))

    private fun reject(status: Int, code: String): Nothing = throw Rejected(status, code)

    private fun send(exchange: HttpExchange, status: Int, body: Map<String, Any?>? = null) {
        val bytes = body?.let(CanonicalJson::bytes)
        if (bytes != null) exchange.responseHeaders.set("Content-Type", "application/json")
        exchange.sendResponseHeaders(status, bytes?.size?.toLong() ?: -1)
        if (bytes != null) exchange.responseBody.write(bytes)
    }
}

internal fun MinimizedResult.publicResponse(): Map<String, Any?> = buildMap {
    put("requestId", requestId)
    put("state", outcome.name)
    val age = ageProof
    if (age == null) {
        put("findingCodes", findingCodes.sorted())
        put("claims", claims.mapValues { (key, value) ->
            if (key == "member") value == "true" else value
        })
    } else {
        put("age_at_least_18", true)
        put("profile_id", age.profileId)
        put("profile_version", age.profileVersion)
        put("findings", mapOf(
            "proof_cryptography" to age.findings.proofCryptography,
            "holder_binding" to age.findings.holderBinding,
            "status" to age.findings.status,
            "overall" to age.findings.overall,
        ))
    }
}
