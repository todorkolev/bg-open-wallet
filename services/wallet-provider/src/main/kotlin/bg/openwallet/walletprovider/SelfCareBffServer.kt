package bg.openwallet.walletprovider

import bg.openwallet.portal.PortalProxy
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.httpMethod
import io.ktor.server.request.receiveChannel
import io.ktor.server.request.uri
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.utils.io.core.readBytes
import io.ktor.utils.io.readRemaining
import kotlinx.coroutines.CancellationException
import java.net.InetAddress
import java.net.URI

private const val SESSION_COOKIE = "__Host-bgow-selfcare"
private const val AUTH_PATH = "/auth/selfcare"
private const val API_PATH = "/api/selfcare"
private val SESSION_TOKEN = Regex("[A-Za-z0-9_-]{43}")
private val EMPTY_REQUEST = JsonValue.Object(emptyMap())

/** Public browser adapter. The existing provider API and lifecycle authority remain internal to the edge. */
internal class SelfCareBffServer(
    private val selfCare: FullSelfCare?,
    trustedProxyCidrs: List<String>,
    mailboxUrl: String,
    private val rpId: String = SELFCARE_RP_ID,
) {
    private val origin = "https://$rpId"
    private val proxy = PortalProxy(trustedProxyCidrs)
    private val mailbox = try {
        URI(mailboxUrl)
    } catch (failure: java.net.URISyntaxException) {
        throw IllegalArgumentException("BGOW_SELFCARE_MAILBOX_URL must be an absolute HTTP(S) URL without credentials", failure)
    }.also {
        require(it.scheme in setOf("http", "https") && hasValidUriAuthority(it)) {
            "BGOW_SELFCARE_MAILBOX_URL must be an absolute HTTP(S) URL without credentials"
        }
    }.toASCIIString()

    fun mount(route: Route) = with(route) {
        val operations = SELFCARE_REQUEST_FIELDS.keys - "units"
        operations.forEach { operation ->
            val path = if (operation.startsWith("auth/")) "$AUTH_PATH/${operation.substringAfter('/')}" else "$API_PATH/$operation"
            post(path) { handle(call, path, operation) }
        }
        get("$API_PATH/config") { handle(call, "$API_PATH/config", "config") }
        post("$API_PATH/rights") { handle(call, "$API_PATH/rights", "rights") }
        get("$API_PATH/units") { handle(call, "$API_PATH/units", "units") }
        post("$API_PATH/migration/guidance") { handle(call, "$API_PATH/migration/guidance", "migration/guidance") }
        post("$AUTH_PATH/cancel") { handle(call, "$AUTH_PATH/cancel", "auth/cancel") }
        post("$AUTH_PATH/logout") { handle(call, "$AUTH_PATH/logout", "logout") }
    }

    private suspend fun handle(call: ApplicationCall, path: String, operation: String) {
        call.response.header(HttpHeaders.CacheControl, "no-store, private")
        call.response.header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        call.response.header("X-Frame-Options", "DENY")
        call.response.header("Referrer-Policy", "no-referrer")
        call.response.header("X-Content-Type-Options", "nosniff")

        val (body, status) = try {
            val service = if (operation == "config") null else selfCare ?: throw SelfCareRejected("PROFILE_DISABLED")
            if (call.request.uri != path) throw SelfCareRejected("REQUEST_REJECTED")
            val client = proxy.client(InetAddress.ofLiteral(call.request.local.remoteAddress), call.request.headers::getAll)
            if (client.host.lowercase().removeSuffix(":443") != rpId) throw SelfCareRejected("HOST_REJECTED")
            val origins = call.request.headers.getAll(HttpHeaders.Origin)
            if ((call.request.httpMethod != HttpMethod.Get || origins != null) && origins != listOf(origin)) {
                throw SelfCareRejected("ORIGIN_REJECTED")
            }
            val authorization = call.browserSession()?.let { "Bearer $it" }
            val csrf = call.request.headers.getAll("X-CSRF-Token")?.singleOrNull()?.takeIf(SESSION_TOKEN::matches)
            val request = call.readOperation(operation)
            val response = when (operation) {
                "config" -> Json.objectOf(
                    "mailboxUrl" to Json.quote(mailbox),
                    "rpId" to Json.quote(rpId),
                    "rp_id" to Json.quote(rpId),
                    "origin" to Json.quote(origin),
                )
                else -> checkNotNull(service).handle(operation, request, client.address, authorization, csrf)
            }
            when (operation) {
                "auth/complete" -> call.loginResponse(response)
                "logout" -> {
                    call.response.header(HttpHeaders.SetCookie, sessionCookie("", 0))
                    response
                }
                else -> response
            } to if (operation == "rights") HttpStatusCode.Accepted else HttpStatusCode.OK
        } catch (failure: SelfCareRejected) {
            val status = when (failure.code) {
                "PROFILE_DISABLED" -> HttpStatusCode.NotFound
                "HOST_REJECTED", "ORIGIN_REJECTED", "CSRF_REJECTED" -> HttpStatusCode.Forbidden
                "SESSION_REJECTED", "SESSION_EXPIRED" -> HttpStatusCode.Unauthorized
                "SOURCE_RATE_LIMITED" -> HttpStatusCode.TooManyRequests
                else -> HttpStatusCode.BadRequest
            }
            Json.objectOf("error" to Json.quote(failure.code)) to status
        } catch (_: IllegalArgumentException) {
            """{"error":"REQUEST_REJECTED"}""" to HttpStatusCode.BadRequest
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            """{"error":"AUTHORITY_UNAVAILABLE"}""" to HttpStatusCode.ServiceUnavailable
        }
        call.respondText(body, ContentType.Application.Json, status)
    }

    @Suppress("DEPRECATION")
    private suspend fun ApplicationCall.readOperation(operation: String): JsonValue.Object = try {
        if (operation == "units" || operation == "config") {
            require(receiveChannel().readRemaining(1L).readBytes().isEmpty())
            EMPTY_REQUEST
        } else {
            val fields = when (operation) {
                "migration/guidance" -> setOf("scope", "transferMode")
                "auth/cancel" -> setOf("challenge")
                "logout" -> emptySet()
                "rights" -> setOf("controller")
                else -> SELFCARE_REQUEST_FIELDS.getValue(operation)
            }
            requireJsonContentType()
            // The browser must explicitly select a unit for every lifecycle action.
            receiveSelfCareObject(fields, fields).also { parsed ->
                require(parsed.fields.values.all { it is JsonValue.StringValue })
            }
        }
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        throw SelfCareRejected("REQUEST_REJECTED")
    }

    private fun ApplicationCall.loginResponse(response: String): String {
        val result = Json.parse(response) as JsonValue.Object
        val token = result.string("sessionId")
        check(SESSION_TOKEN.matches(token))
        this.response.header(HttpHeaders.SetCookie, sessionCookie(token, SELFCARE_SESSION_SECONDS))
        return Json.canonical(JsonValue.Object(result.fields - "sessionId"))
    }

    private fun ApplicationCall.browserSession(): String? =
        request.headers.getAll(HttpHeaders.Cookie).orEmpty().flatMap { it.split(';') }.map(String::trim)
            .filter { it.startsWith("$SESSION_COOKIE=") }.singleOrNull()
            ?.substringAfter('=')?.takeIf(SESSION_TOKEN::matches)

    private fun sessionCookie(token: String, seconds: Long): String =
        "$SESSION_COOKIE=$token; Path=/; Max-Age=$seconds; HttpOnly; Secure; SameSite=Strict"
}
