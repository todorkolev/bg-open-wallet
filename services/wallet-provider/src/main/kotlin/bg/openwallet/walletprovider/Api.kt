package bg.openwallet.walletprovider

import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.call
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing

fun Application.walletProviderApi(service: WalletProviderService) {
    routing {
        get("/livez") {
            healthResponse {
                call.rejectUnexpectedHealthRequest()
                call.respondText("{\"status\":\"live\"}", ContentType.Application.Json)
            }
        }
        get("/readyz") {
            healthResponse {
                call.rejectUnexpectedHealthRequest()
                if (service.ready()) {
                    call.respondText("{\"status\":\"ready\"}", ContentType.Application.Json)
                } else {
                    call.respondText(
                        "{\"status\":\"not-ready\"}", ContentType.Application.Json, HttpStatusCode.ServiceUnavailable,
                    )
                }
            }
        }
        post("/v1/bootstrap") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
                val request = call.receiveObject(setOf("attempt_id", "binding_secret"), setOf())
                val result = service.startBootstrap(
                    StartBootstrapCommand(request.optionalString("attempt_id"), request.optionalString("binding_secret")),
                )
                Json.objectOf(
                    "account_handle" to Json.quote(result.accountHandle),
                    "attempt_id" to Json.quote(result.attemptId),
                    "binding_secret" to Json.quote(result.bindingSecret),
                    "device_challenge" to Json.quote(result.deviceChallenge),
                    "expires_at" to Json.quote(result.expiresAt.toString()),
                    "unit_handle" to Json.quote(result.unitHandle),
                    "webauthn_challenge" to Json.quote(result.webauthnChallenge),
                )
            }
        }
        post("/v1/bootstrap/activate") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
                val request = call.receiveObject(
                    setOf("attempt_id", "attestation_object", "binding_secret", "client_data_json", "device_evidence", "device_evidence_signature"),
                )
                val result = service.activate(
                    ActivateCommand(
                        request.string("attempt_id"),
                        request.string("binding_secret"),
                        Encoding.decodeBase64Url(request.string("client_data_json")),
                        Encoding.decodeBase64Url(request.string("attestation_object")),
                        Encoding.decodeBase64Url(request.string("device_evidence")),
                        Encoding.decodeBase64Url(request.string("device_evidence_signature")),
                    ),
                )
                Json.objectOf(
                    "account_handle" to Json.quote(result.accountHandle),
                    "credential_flow_ka_count" to result.credentialFlowKaCount.toString(),
                    "credential_flow_wia_count" to result.credentialFlowWiaCount.toString(),
                    "idempotent_replay" to result.idempotentReplay.toString(),
                    "session_expires_at" to (result.sessionExpiresAt?.let { Json.quote(it.toString()) } ?: "null"),
                    "session_handle" to (result.sessionHandle?.let(Json::quote) ?: "null"),
                    "session_token" to (result.sessionToken?.let(Json::quote) ?: "null"),
                    "state" to Json.quote(result.state.name),
                    "unit_handle" to Json.quote(result.unitHandle),
                )
            }
        }
        post("/internal/v1/issuer-nonces") {
            internalResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(
                    setOf(
                        "host", "user-agent", "accept", "accept-encoding", "content-type", "content-length",
                        "x-bgow-issuer-timestamp", "x-bgow-issuer-signature",
                    ),
                )
                val timestamp = call.request.headers["X-BGOW-Issuer-Timestamp"]
                    ?: throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
                val signature = call.request.headers["X-BGOW-Issuer-Signature"]?.let(Encoding::decodeBase64Url)
                    ?: throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
                val body = call.receiveText().toByteArray(Charsets.UTF_8)
                if (body.size > 1_048_576) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
                val nonce = service.registerIssuerNonce(body, timestamp, signature)
                Json.objectOf(
                    "expires_at" to Json.quote(nonce.expiresAt.toString()),
                    "receipt_id" to Json.quote(nonce.receiptId),
                )
            }
        }
        post("/v1/issuance") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(
                    setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length", "authorization"),
                )
                val token = call.request.headers[HttpHeaders.Authorization]
                    ?.takeIf { it.startsWith("Bearer ") }
                    ?.removePrefix("Bearer ")
                    ?: throw WalletProviderException("WUA_AUTHENTICATION_FAILED")
                val request = call.receiveObject(
                    setOf("kind", "nonce_receipt_id", "process_id", "target_key_handles"),
                    setOf("kind", "nonce_receipt_id", "target_key_handles"),
                )
                val result = service.issue(
                    IssueCommand(
                        token,
                        request.optionalString("process_id"),
                        IssuanceKind.valueOf(request.string("kind")),
                        request.string("nonce_receipt_id"),
                        request.stringList("target_key_handles"),
                    ),
                )
                Json.objectOf(
                    "ka" to Json.quote(result.ka.compactJwt),
                    "ka_status_index" to result.ka.status.index.toString(),
                    "process_id" to Json.quote(result.processId),
                    "wia" to Json.quote(result.wia.compactJwt),
                    "wia_status_index" to result.wia.status.index.toString(),
                )
            }
        }
        route("/v1/wus") {
            post {
                publicResponse {
                    call.requireJsonContentType()
                    service.rejectWusInvocation()
                }
            }
        }
    }
}

private suspend fun io.ktor.server.application.ApplicationCall.receiveObject(
    allowedFields: Set<String>,
    requiredFields: Set<String> = allowedFields,
): JsonValue.Object {
    val text = receiveText()
    if (text.toByteArray(Charsets.UTF_8).size > 1_048_576) throw WalletProviderException("WUA_REQUEST_INVALID")
    return parseRequestObject(text, allowedFields, requiredFields)
}

internal fun parseRequestObject(
    text: String,
    allowedFields: Set<String>,
    requiredFields: Set<String> = allowedFields,
): JsonValue.Object {
    val result = Json.parse(text) as? JsonValue.Object ?: throw WalletProviderException("WUA_REQUEST_INVALID")
    if (!allowedFields.containsAll(result.fields.keys) || !result.fields.keys.containsAll(requiredFields)) {
        throw WalletProviderException("WUA_REQUEST_INVALID")
    }
    return result
}

private fun JsonValue.Object.optionalString(name: String): String? = when (val value = fields[name]) {
    null -> null
    is JsonValue.StringValue -> value.value
    else -> throw WalletProviderException("WUA_REQUEST_INVALID")
}

private fun io.ktor.server.application.ApplicationCall.rejectUnexpectedRequest(allowedHeaders: Set<String>) {
    if (request.queryParameters.names().isNotEmpty()) throw WalletProviderException("WUA_REQUEST_INVALID")
    if (request.headers.names().map(String::lowercase).any { it !in allowedHeaders }) {
        throw WalletProviderException("WUA_REQUEST_INVALID")
    }
}

private suspend fun io.ktor.server.application.ApplicationCall.rejectUnexpectedHealthRequest() {
    rejectUnexpectedRequest(HEALTH_HEADERS)
    if (receiveText().isNotEmpty()) throw WalletProviderException("WUA_REQUEST_INVALID")
}

private fun io.ktor.server.application.ApplicationCall.requireJsonContentType() {
    val declarations = request.headers.getAll(HttpHeaders.ContentType)
    if (declarations == null || declarations.size != 1) throw UnsupportedJsonContentTypeException()
    if (!MediaTypeParser(declarations.single()).isApplicationJson()) throw UnsupportedJsonContentTypeException()
}

/** RFC 9110 media-type, token, parameter, quoted-string and quoted-pair grammar. */
private class MediaTypeParser(private val value: String) {
    private var offset = 0

    fun isApplicationJson(): Boolean {
        skipOws()
        val type = token() ?: return false
        if (!take('/')) return false
        val subtype = token() ?: return false
        while (true) {
            skipOws()
            if (offset == value.length) {
                return type.equals("application", ignoreCase = true) && subtype.equals("json", ignoreCase = true)
            }
            if (!take(';')) return false
            skipOws()
            if (token() == null || !take('=')) return false
            if (!parameterValue()) return false
        }
    }

    private fun parameterValue(): Boolean = when (value.getOrNull(offset)) {
        '"' -> quotedString()
        else -> token() != null
    }

    private fun quotedString(): Boolean {
        if (!take('"')) return false
        while (offset < value.length) {
            val character = value[offset++]
            when {
                character == '"' -> return true
                character == '\\' -> {
                    val escaped = value.getOrNull(offset++) ?: return false
                    if (!escaped.isQuotedPairCharacter()) return false
                }
                !character.isQuotedTextCharacter() -> return false
            }
        }
        return false
    }

    private fun token(): String? {
        val start = offset
        while (value.getOrNull(offset)?.isTokenCharacter() == true) offset++
        return value.substring(start, offset).takeIf(String::isNotEmpty)
    }

    private fun skipOws() {
        while (value.getOrNull(offset) == ' ' || value.getOrNull(offset) == '\t') offset++
    }

    private fun take(character: Char): Boolean {
        if (value.getOrNull(offset) != character) return false
        offset++
        return true
    }
}

private fun Char.isTokenCharacter(): Boolean =
    isLetterOrDigit() && code < 128 || this in "!#$%&'*+-.^_`|~"

private fun Char.isQuotedTextCharacter(): Boolean =
    this == '\t' || this == ' ' || this == '!' || code in 0x23..0x5b || code in 0x5d..0x7e || code in 0x80..0xff

private fun Char.isQuotedPairCharacter(): Boolean =
    this == '\t' || this == ' ' || code in 0x21..0x7e || code in 0x80..0xff

private val HEALTH_HEADERS = setOf(
    "accept", "accept-encoding", "connection", "content-length", "content-type", "host", "http2-settings",
    "transfer-encoding", "upgrade", "user-agent",
)

private class UnsupportedJsonContentTypeException : RuntimeException()

private suspend fun io.ktor.server.routing.RoutingContext.healthResponse(block: suspend () -> Unit) {
    try {
        block()
    } catch (_: RuntimeException) {
        call.respondText(
            "{\"code\":\"WUA_HEALTH_REQUEST_REJECTED\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    }
}

private suspend fun io.ktor.server.routing.RoutingContext.publicResponse(block: suspend () -> String) {
    try {
        call.respondText(block(), ContentType.Application.Json)
    } catch (_: UnsupportedJsonContentTypeException) {
        call.respondText(
            "{\"code\":\"WUA_UNSUPPORTED_MEDIA_TYPE\"}",
            ContentType.Application.Json,
            HttpStatusCode.UnsupportedMediaType,
        )
    } catch (_: WalletProviderException) {
        call.respondText(
            "{\"code\":\"WUA_REQUEST_REJECTED\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    } catch (_: IllegalArgumentException) {
        call.respondText(
            "{\"code\":\"WUA_REQUEST_REJECTED\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    } catch (_: RuntimeException) {
        call.respondText(
            "{\"code\":\"WUA_REQUEST_REJECTED\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    }
}

private suspend fun io.ktor.server.routing.RoutingContext.internalResponse(block: suspend () -> String) {
    try {
        call.respondText(block(), ContentType.Application.Json)
    } catch (_: UnsupportedJsonContentTypeException) {
        call.respondText(
            "{\"code\":\"WUA_INTERNAL_UNSUPPORTED_MEDIA_TYPE\"}",
            ContentType.Application.Json,
            HttpStatusCode.UnsupportedMediaType,
        )
    } catch (_: WalletProviderException) {
        call.respondText(
            "{\"code\":\"WUA_INTERNAL_REQUEST_REJECTED\"}",
            ContentType.Application.Json,
            HttpStatusCode.Unauthorized,
        )
    } catch (_: RuntimeException) {
        call.respondText(
            "{\"code\":\"WUA_INTERNAL_REQUEST_REJECTED\"}",
            ContentType.Application.Json,
            HttpStatusCode.Unauthorized,
        )
    }
}
