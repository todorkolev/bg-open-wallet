package bg.openwallet.rpreg

import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.core.io.buffer.DataBufferLimitException
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.web.reactive.function.server.ServerRequest
import org.springframework.web.reactive.function.server.ServerResponse
import org.springframework.web.reactive.function.BodyExtractors
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import java.nio.charset.StandardCharsets

private const val MAX_REQUEST_BYTES = 65_536

class RpRegistryHttpHandler(
    private val service: RpRegistryService,
    private val profile: CanonicalRpProfile,
    private val context: RunContext,
) {
    fun current(request: ServerRequest): Mono<ServerResponse> = guarded {
        requireRetrievalRequest(request)
        if (request.pathVariable("run_id") != context.runId) throw RegistryRefusal(RefusalCode.WRONG_RP)
        val head = service.current()
        ServerResponse.ok()
            .header(HttpHeaders.CONTENT_TYPE, profile.currentResponseMediaType)
            .header(HttpHeaders.CACHE_CONTROL, profile.currentResponseCacheControl)
            .header("ETag", "\"${sha256Hex(head.compact.bytes())}\"")
            .bodyValue(head.compact.bytes())
    }

    /** Readiness exposes an unreconciled persistence failure instead of hiding it behind per-request refusals. */
    fun readiness(request: ServerRequest): Mono<ServerResponse> = guarded {
        requireMethod(request, HttpMethod.GET)
        requireNoQuery(request)
        val readiness = service.readiness()
        val body = JSON.createObjectNode().put("ready", readiness.ready)
        readiness.reason?.let { body.put("code", it) }
        jsonResponse(if (readiness.ready) HttpStatus.OK else HttpStatus.SERVICE_UNAVAILABLE, body)
    }

    fun chain(request: ServerRequest): Mono<ServerResponse> = guarded {
        requireRetrievalRequest(request)
        if (request.pathVariable("run_id") != context.runId) throw RegistryRefusal(RefusalCode.WRONG_RP)
        val first = request.pathVariable("first_sequence").toLongOrNull() ?: throw RegistryRefusal(RefusalCode.WRONG_BODY)
        val target = request.pathVariable("target_head_sequence").toLongOrNull() ?: throw RegistryRefusal(RefusalCode.WRONG_BODY)
        jsonResponse(HttpStatus.OK, service.chainPage(first, target), profile.chainResponseMediaType)
    }

    fun successors(request: ServerRequest): Mono<ServerResponse> = guarded {
        requireRetrievalRequest(request)
        if (request.pathVariable("run_id") != context.runId) throw RegistryRefusal(RefusalCode.WRONG_RP)
        val after = request.pathVariable("after_sequence").toLongOrNull()
            ?.takeIf { it >= -1 && it < Long.MAX_VALUE }
            ?: throw RegistryRefusal(RefusalCode.WRONG_BODY)
        val target = request.pathVariable("target_head_sequence").toLongOrNull()
            ?.takeIf { it >= 0 }
            ?: throw RegistryRefusal(RefusalCode.WRONG_BODY)
        jsonResponse(HttpStatus.OK, service.chainPage(after + 1, target), profile.chainResponseMediaType)
    }

    fun lifecycle(request: ServerRequest): Mono<ServerResponse> = rawJson(request) { raw ->
        val head = service.lifecycle(
            request.pathVariable("use_case_id"), raw,
            request.headers().firstHeader("X-Request-ID"),
            request.headers().firstHeader("Idempotency-Key"),
            request.headers().firstHeader("X-BGOW-Maker-Approval"),
            request.headers().firstHeader("X-BGOW-Checker-Approval"),
        )
        jsonResponse(HttpStatus.OK, JSON.createObjectNode().put("outcome", "PUBLISHED")
            .put("sequence", head.sequence).put("compact_jws_sha256", sha256Hex(head.compact.bytes())))
    }

    fun admission(request: ServerRequest): Mono<ServerResponse> = rawJson(request) { raw ->
        jsonResponse(HttpStatus.OK, service.admit(raw))
    }

    fun lookup(request: ServerRequest): Mono<ServerResponse> = rawJson(request) { raw ->
        jsonResponse(HttpStatus.OK, service.lookup(raw, request.headers().firstHeader("X-BGOW-Lookup-Authorization")))
    }

    private fun rawJson(request: ServerRequest, action: (ByteArray) -> Mono<ServerResponse>): Mono<ServerResponse> {
        return try {
            requireMethod(request, HttpMethod.POST)
            requireNoQuery(request)
            val contentType = request.headers().firstHeader(HttpHeaders.CONTENT_TYPE)
            if (contentType != MediaType.APPLICATION_JSON_VALUE) throw RegistryRefusal(RefusalCode.WRONG_CONTENT_TYPE)
            val accept = request.headers().firstHeader(HttpHeaders.ACCEPT)
            if (accept != null && accept != MediaType.APPLICATION_JSON_VALUE && accept != "*/*") {
                throw RegistryRefusal(RefusalCode.WRONG_ACCEPT)
            }
            DataBufferUtils.join(request.body(BodyExtractors.toDataBuffers()), MAX_REQUEST_BYTES)
                .map { buffer ->
                    try {
                        val bytes = ByteArray(buffer.readableByteCount())
                        buffer.read(bytes)
                        bytes
                    } finally {
                        DataBufferUtils.release(buffer)
                    }
                }
                .defaultIfEmpty(ByteArray(0))
                .publishOn(Schedulers.boundedElastic())
                .flatMap { bytes -> action(bytes.copyOf()) }
                .onErrorResume(::failureResponse)
        } catch (failure: Throwable) {
            failureResponse(failure)
        }
    }

    private fun guarded(action: () -> Mono<ServerResponse>): Mono<ServerResponse> =
        Mono.defer { action() }
            .subscribeOn(Schedulers.boundedElastic())
            .onErrorResume(::failureResponse)

    private fun requireMethod(request: ServerRequest, vararg allowed: HttpMethod) {
        if (request.method() !in allowed) throw RegistryRefusal(RefusalCode.WRONG_METHOD)
    }

    private fun requireNoQuery(request: ServerRequest) {
        if (request.uri().rawQuery != null || request.uri().rawFragment != null) throw RegistryRefusal(RefusalCode.WRONG_BODY)
        if (request.cookies().isNotEmpty()) throw RegistryRefusal(RefusalCode.WRONG_BODY)
    }

    private fun requireRetrievalRequest(request: ServerRequest) {
        requireMethod(request, HttpMethod.valueOf(profile.retrievalMethod))
        if (!sameOrigin(request.uri(), profile.retrievalOrigin)) throw RegistryRefusal(RefusalCode.WRONG_ORIGIN)
        val restrictions = profile.retrievalRestrictions
        if (RetrievalRestriction.CREDENTIALS in restrictions && request.headers().asHttpHeaders().headerSet().any { header ->
                val lower = header.key.lowercase()
                lower == "authorization" || lower == "proxy-authorization" || lower == "x-api-key" ||
                    lower.endsWith("-authorization") || lower.endsWith("-credential") || lower.endsWith("-credentials")
            }
        ) throw RegistryRefusal(RefusalCode.REQUEST_CREDENTIALS_PROHIBITED)
        if (RetrievalRestriction.QUERY in restrictions && request.uri().rawQuery != null) {
            throw RegistryRefusal(RefusalCode.WRONG_BODY)
        }
        if (RetrievalRestriction.FRAGMENT in restrictions && request.uri().rawFragment != null) {
            throw RegistryRefusal(RefusalCode.WRONG_BODY)
        }
        if (RetrievalRestriction.COOKIES in restrictions && request.cookies().isNotEmpty()) {
            throw RegistryRefusal(RefusalCode.WRONG_BODY)
        }
        if ((RetrievalRestriction.REDIRECT in restrictions || RetrievalRestriction.BUSINESS_IDENTIFIER in restrictions) &&
            (request.headers().contentLength().orElse(0L) != 0L || request.headers().firstHeader(HttpHeaders.TRANSFER_ENCODING) != null)
        ) throw RegistryRefusal(RefusalCode.WRONG_BODY)
    }

    private fun failureResponse(failure: Throwable): Mono<ServerResponse> = when (failure) {
        is RegistryRefusal -> errorResponse(failure)
        is DataBufferLimitException -> errorResponse(RegistryRefusal(RefusalCode.WRONG_BODY, failure))
        else -> jsonResponse(HttpStatus.INTERNAL_SERVER_ERROR, JSON.createObjectNode()
            .put("code", "INTERNAL_FAILURE").put("attributed_to", "UNATTRIBUTED_INTERNAL").put("retryable", false))
    }

    private fun errorResponse(refusal: RegistryRefusal): Mono<ServerResponse> {
        val status = when (refusal.code) {
            RefusalCode.WRONG_METHOD -> HttpStatus.METHOD_NOT_ALLOWED
            RefusalCode.ROUTE_ABSENT, RefusalCode.WRONG_RP -> HttpStatus.NOT_FOUND
            RefusalCode.INVALID_TRANSITION, RefusalCode.IDEMPOTENCY_CONFLICT -> HttpStatus.CONFLICT
            RefusalCode.SIGNER_UNAVAILABLE, RefusalCode.RECOVERY_CHAIN_INVALID -> HttpStatus.SERVICE_UNAVAILABLE
            else -> HttpStatus.FORBIDDEN
        }
        return jsonResponse(status, JSON.createObjectNode().put("code", refusal.code.name)
            .put("attributed_to", "SVC-RPREG").put("retryable", false))
    }

    private fun jsonResponse(status: HttpStatus, node: tools.jackson.databind.JsonNode, mediaType: String = MediaType.APPLICATION_JSON_VALUE): Mono<ServerResponse> =
        ServerResponse.status(status).header(HttpHeaders.CONTENT_TYPE, mediaType).header(HttpHeaders.CACHE_CONTROL, "no-store")
            .bodyValue(Jcs.encode(node))
}

private fun sameOrigin(actual: java.net.URI, expected: java.net.URI): Boolean =
    actual.scheme.equals(expected.scheme, ignoreCase = true) &&
        actual.host.equals(expected.host, ignoreCase = true) &&
        effectivePort(actual) == effectivePort(expected)

private fun effectivePort(uri: java.net.URI): Int = when {
    uri.port >= 0 -> uri.port
    uri.scheme.equals("https", ignoreCase = true) -> 443
    uri.scheme.equals("http", ignoreCase = true) -> 80
    else -> -1
}
