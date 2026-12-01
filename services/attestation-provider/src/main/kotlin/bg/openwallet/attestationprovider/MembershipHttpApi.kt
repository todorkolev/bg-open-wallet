package bg.openwallet.attestationprovider

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpHandler
import com.sun.net.httpserver.HttpsExchange
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayOutputStream
import java.net.SocketTimeoutException
import java.time.Duration
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/** Install on the dedicated membership HTTPS origin only when FULL is selected. */
class MembershipHttpApi(
    private val issuer: MembershipIssuer,
    private val permits: Semaphore = Semaphore(MembershipApplication.DEFAULT_MAX_CONCURRENT_REQUESTS),
    private val deadlines: ScheduledThreadPoolExecutor? = null,
    private val requestTimeout: Duration = MembershipApplication.DEFAULT_REQUEST_TIMEOUT,
) : HttpHandler {
    override fun handle(exchange: HttpExchange) {
        exchange.use {
            if (!permits.tryAcquire()) {
                runCatching { writeResponse(exchange, error(MembershipFailure.CAPACITY)) }
                return
            }
            val worker = Thread.currentThread()
            val deadlineNanos = System.nanoTime() + requestTimeout.toNanos()
            val timeout = deadlines?.schedule({
                runCatching { exchange.close() }
                worker.interrupt()
            }, requestTimeout.toNanos(), TimeUnit.NANOSECONDS)
            try {
                val response = try {
                    route(exchange, deadlineNanos)
                } catch (failure: MembershipRefusal) {
                    error(failure.reason)
                } catch (_: ProtocolFailure) {
                    error(MembershipFailure.INVALID_PROOF)
                } catch (_: tools.jackson.core.JacksonException) {
                    error(MembershipFailure.INVALID_REQUEST)
                } catch (_: IllegalArgumentException) {
                    error(MembershipFailure.INVALID_REQUEST)
                } catch (_: Exception) {
                    error(MembershipFailure.UNAVAILABLE)
                }
                runCatching { writeResponse(exchange, response) }
            } finally {
                timeout?.cancel(false)
                permits.release()
            }
        }
    }

    private fun writeResponse(exchange: HttpExchange, response: Response) {
        exchange.responseHeaders.set("Cache-Control", "no-store")
        if (response.body != null) exchange.responseHeaders.set("Content-Type", "application/json")
        if (response.status == 401) exchange.responseHeaders.set("WWW-Authenticate", "DPoP")
        exchange.sendResponseHeaders(response.status, response.body?.size?.toLong() ?: -1)
        response.body?.let { exchange.responseBody.write(it) }
    }

    private data class Response(val status: Int, val body: ByteArray? = null)

    private fun route(exchange: HttpExchange, deadlineNanos: Long): Response {
        if (exchange !is HttpsExchange || exchange.singleHeader("Host") != "membership.issuer.bg-open-wallet.test" ||
            exchange.requestURI.rawQuery != null) return Response(404)
        val path = exchange.requestURI.rawPath
        if (exchange.requestMethod == "GET" && path == "/.well-known/openid-credential-issuer") {
            return Response(200, issuer.metadata().bytes())
        }
        if (exchange.requestMethod != "POST") return Response(404)
        return when (path) {
            "/credential-offer" -> {
                val payload = exchange.objectBody(deadlineNanos, "mode")
                Response(200, issuer.offer(MembershipMode.valueOf(payload.memberText("mode"))).json().bytes())
            }
            "/nonce" -> {
                if (exchange.requestBody.read() != -1) membershipRefusal(MembershipFailure.INVALID_REQUEST)
                response(200, JSON.createObjectNode().put("c_nonce", issuer.nonce()))
            }
            "/credential" -> {
                val body = exchange.objectBody(deadlineNanos, "credential_configuration_id", "proofs")
                if (body.memberText("credential_configuration_id") != bg.openwallet.services.catalogue.MEMBERSHIP_PROFILE) {
                    membershipRefusal(MembershipFailure.INVALID_REQUEST)
                }
                val proofs = body["proofs"] as? ObjectNode ?: membershipRefusal(MembershipFailure.INVALID_REQUEST)
                if (proofs.propertyNames().toSet() != setOf("jwt") || !proofs["jwt"].isArray || proofs["jwt"].size() !in 1..2) {
                    membershipRefusal(MembershipFailure.INVALID_REQUEST)
                }
                val encodedProofs = proofs["jwt"]
                val jwts = (0 until encodedProofs.size()).map { index ->
                    encodedProofs[index].takeIf { it.isString && it.asString().isNotBlank() }?.asString()
                        ?: membershipRefusal(MembershipFailure.INVALID_REQUEST)
                }
                result(issuer.credential(MembershipCredentialRequest(exchange.token(), exchange.requiredHeader("DPoP"),
                    exchange.requiredHeader("OAuth-Client-Attestation"), jwts)))
            }
            "/deferred_credential", "/deferred_credential/cancel" -> {
                val transaction = exchange.objectBody(deadlineNanos, "transaction_id").memberText("transaction_id")
                val token = exchange.token()
                val dpop = exchange.requiredHeader("DPoP")
                if (path.endsWith("/cancel")) {
                    issuer.cancel(transaction, token, dpop)
                    Response(204)
                } else {
                    result(issuer.complete(transaction, token, dpop))
                }
            }
            else -> Response(404)
        }
    }

    private fun result(result: MembershipResult): Response = when (result) {
        is MembershipResult.Issued -> {
            val credentials = JSON.createArrayNode()
            result.credentials.forEach { credentials.add(JSON.createObjectNode().put("credential", it)) }
            response(200, JSON.createObjectNode().set("credentials", credentials))
        }
        is MembershipResult.Deferred -> response(202, JSON.createObjectNode()
            .put("transaction_id", result.transactionId).put("interval", result.interval))
    }

    private fun HttpExchange.objectBody(deadlineNanos: Long, vararg fields: String): ObjectNode {
        if (singleHeader("Content-Type")?.substringBefore(';')?.trim()?.lowercase() != "application/json") {
            membershipRefusal(MembershipFailure.INVALID_REQUEST)
        }
        val output = ByteArrayOutputStream(minOf(MAX_BODY, 4096))
        val chunk = ByteArray(4096)
        val bytes = try {
            while (true) {
                if (System.nanoTime() > deadlineNanos) throw SocketTimeoutException("request body deadline exceeded")
                val remaining = MAX_BODY + 1 - output.size()
                val read = requestBody.read(chunk, 0, minOf(chunk.size, remaining))
                if (read == -1) break
                output.write(chunk, 0, read)
                if (output.size() > MAX_BODY) membershipRefusal(MembershipFailure.INVALID_REQUEST)
            }
            output.toByteArray()
        } finally {
            chunk.fill(0)
        }
        if (bytes.size !in 2..MAX_BODY) membershipRefusal(MembershipFailure.INVALID_REQUEST)
        val parsed = JSON.readTree(bytes) as? ObjectNode ?: membershipRefusal(MembershipFailure.INVALID_REQUEST)
        if (parsed.propertyNames().toSet() != fields.toSet()) membershipRefusal(MembershipFailure.INVALID_REQUEST)
        return parsed
    }

    private fun HttpExchange.token(): String = singleHeader("Authorization")?.takeIf {
        it.startsWith("DPoP ") && it.length > 5
    }?.substring(5) ?: membershipRefusal(MembershipFailure.INVALID_TOKEN)

    private fun HttpExchange.requiredHeader(name: String): String = singleHeader(name)
        ?: membershipRefusal(MembershipFailure.INVALID_PROOF)

    private fun HttpExchange.singleHeader(name: String): String? = requestHeaders[name]?.singleOrNull()?.takeIf {
        it.isNotBlank() && it.length <= MAX_BODY
    }

    private fun error(reason: MembershipFailure): Response = response(when (reason) {
        MembershipFailure.INVALID_TOKEN, MembershipFailure.INVALID_PROOF -> 401
        MembershipFailure.POLICY_REFUSED, MembershipFailure.UNAVAILABLE, MembershipFailure.CAPACITY -> 503
        else -> 400
    }, JSON.createObjectNode().put("error", when (reason) {
        MembershipFailure.POLICY_REFUSED, MembershipFailure.UNAVAILABLE, MembershipFailure.CAPACITY -> "temporarily_unavailable"
        MembershipFailure.EXPIRED_TRANSACTION -> "invalid_transaction_id"
        else -> reason.name.lowercase()
    }))

    private fun response(status: Int, payload: ObjectNode) = Response(status, Jcs.encode(payload))
    private companion object { const val MAX_BODY = 32_768 }
}
