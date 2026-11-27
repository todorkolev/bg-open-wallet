package bg.openwallet.verifier

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private const val MAX_BODY_BYTES = 65_536
private val REQUEST_PATH = Regex("/oid4vp/request/([A-Za-z0-9_-]{43})")
private val RESPONSE_PATH = Regex("/oid4vp/response/([A-Za-z0-9_-]{43})")
private val CONTROL_PATH = Regex("/v1/presentations(?:/([A-Za-z0-9_-]{43})(/result)?)?")

/** Local HTTP listener. The ingress must expose wallet routes separately from the protected RP API. */
class VerifierHttpServer(
    address: InetSocketAddress,
    private val backend: PresentationBackend,
    token: String,
) : AutoCloseable {
    private val bearer = "Bearer ${token.also { require(it.matches(Regex("[A-Za-z0-9_-]{32,256}"))) }}".toByteArray(UTF_8)
    private val server = HttpServer.create(address.also {
        require(it.address?.isLoopbackAddress == true) { "terminate TLS at the local ingress" }
    }, 16)
    private val executor = Executors.newFixedThreadPool(4)
    private val cleanup = Executors.newSingleThreadScheduledExecutor()
    val port: Int get() = server.address.port

    init {
        server.executor = executor
        server.createContext("/") { exchange -> handle(exchange) }
    }

    fun start() {
        server.start()
        cleanup.scheduleWithFixedDelay(backend::purgeExpired, 1, 1, TimeUnit.SECONDS)
    }

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
        cleanup.shutdownNow()
    }

    private fun handle(exchange: HttpExchange) = exchange.use {
        try {
            require(exchange.requestURI.rawQuery == null)
            val path = exchange.requestURI.rawPath
            val request = REQUEST_PATH.matchEntire(path)
            val response = RESPONSE_PATH.matchEntire(path)
            val control = CONTROL_PATH.matchEntire(path)
            when {
                request != null -> {
                    requireMethod(exchange, "GET")
                    val fetched = backend.fetch(request.groupValues[1])
                    send(exchange, fetched.status, fetched.contentType, fetched.body)
                }
                response != null -> {
                    requireMethod(exchange, "POST")
                    require(contentType(exchange) == "application/x-www-form-urlencoded")
                    val bytes = readBody(exchange)
                    val encrypted = try {
                        val form = bytes.toString(UTF_8)
                        require(form.startsWith("response=") && '&' !in form)
                        val jwe = URLDecoder.decode(form.substringAfter('='), UTF_8)
                        require(jwe.matches(Regex("[A-Za-z0-9_.-]+")))
                        jwe.toByteArray(UTF_8)
                    } finally { bytes.fill(0) }
                    try { backend.submit(response.groupValues[1], encrypted) } finally { encrypted.fill(0) }
                    json(exchange, 200, emptyMap())
                }
                control != null -> {
                    if (!authorized(exchange)) return@use error(exchange, 403, "RP_REVOKED")
                    control(exchange, control.groupValues[1], control.groupValues[2].isNotEmpty())
                }
                else -> error(exchange, 404, "ROUTE_NOT_FOUND")
            }
        } catch (failure: VerifierRefusal) {
            val status = when (failure.code) {
                RefusalCode.RP_REVOKED -> 403
                RefusalCode.METHOD_NOT_ALLOWED -> 405
                RefusalCode.REQUEST_NOT_FOUND -> 404
                RefusalCode.REQUEST_EXPIRED, RefusalCode.RESULT_EXPIRED -> 410
                RefusalCode.RESPONSE_REPLAY, RefusalCode.RESULT_ALREADY_DELIVERED, RefusalCode.REQUEST_TERMINAL -> 409
                else -> 400
            }
            error(exchange, status, failure.code.name)
        } catch (_: IllegalArgumentException) {
            error(exchange, 400, "MALFORMED_INPUT_REJECTED")
        } catch (_: Exception) {
            error(exchange, 503, "BACKEND_UNAVAILABLE")
        }
    }

    private fun control(exchange: HttpExchange, id: String, result: Boolean) {
        if (id.isEmpty()) {
            requireMethod(exchange, "POST")
            require(contentType(exchange) == "application/json")
            val body = try { StrictJson.objectValue(readBody(exchange)) } catch (_: Exception) {
                throw IllegalArgumentException("invalid request body")
            }
            require(body.keys == setOf("channel", "requestedClaims"))
            val channel = body["channel"] as? String ?: throw IllegalArgumentException("channel required")
            val claims = (body["requestedClaims"] as? List<*>)?.map {
                it as? String ?: throw IllegalArgumentException("invalid claim name")
            } ?: throw IllegalArgumentException("claims required")
            require(claims.size == claims.toSet().size)
            return sendPresentation(exchange, 201, backend.start(PresentationIntent(channel, claims.toSet())))
        }
        if (result) {
            requireMethod(exchange, "POST")
            require(exchange.requestBody.read() == -1)
            val delivered = backend.takeResult(id) ?: return send(exchange, 202)
            return json(exchange, 200, mapOf(
                "requestId" to delivered.requestId, "state" to delivered.outcome.name,
                "findingCodes" to delivered.findingCodes.sorted(), "claims" to delivered.claims,
            ))
        }
        return when (exchange.requestMethod) {
            "GET" -> sendPresentation(exchange, 200, backend.session(id))
            "DELETE" -> { backend.cancel(id); send(exchange, 204) }
            else -> throw VerifierRefusal(RefusalCode.METHOD_NOT_ALLOWED)
        }
    }

    private fun authorized(exchange: HttpExchange): Boolean {
        val authorization = exchange.requestHeaders["Authorization"]?.singleOrNull() ?: return false
        return MessageDigest.isEqual(bearer, authorization.toByteArray(UTF_8)) &&
            exchange.requestHeaders["X-BGOW-Run"]?.singleOrNull() == backend.runId
    }

    private fun requireMethod(exchange: HttpExchange, method: String) {
        if (exchange.requestMethod != method) throw VerifierRefusal(RefusalCode.METHOD_NOT_ALLOWED)
    }

    private fun contentType(exchange: HttpExchange): String? =
        exchange.requestHeaders["Content-Type"]?.singleOrNull()?.substringBefore(';')?.trim()

    private fun readBody(exchange: HttpExchange): ByteArray = exchange.requestBody.readNBytes(MAX_BODY_BYTES + 1).also {
        require(it.isNotEmpty() && it.size <= MAX_BODY_BYTES)
    }

    private fun sendPresentation(exchange: HttpExchange, status: Int, request: PortalPresentation) = json(exchange, status, mapOf(
        "requestId" to request.requestId, "channel" to request.channel,
        "engagement" to request.engagement, "expiresAt" to request.expiresAt.toString(),
    ))

    private fun error(exchange: HttpExchange, status: Int, reason: String) = json(exchange, status, mapOf("error" to reason))

    private fun json(exchange: HttpExchange, status: Int, value: Map<String, Any?>) =
        send(exchange, status, "application/json", CanonicalJson.bytes(value))

    private fun send(exchange: HttpExchange, status: Int, contentType: String? = null, bytes: ByteArray? = null) {
        exchange.responseHeaders.set("Cache-Control", "no-store")
        exchange.responseHeaders.set("Referrer-Policy", "no-referrer")
        exchange.responseHeaders.set("X-Content-Type-Options", "nosniff")
        if (contentType != null) exchange.responseHeaders.set("Content-Type", contentType)
        exchange.sendResponseHeaders(status, bytes?.size?.toLong() ?: -1)
        if (bytes != null) exchange.responseBody.write(bytes)
    }
}
