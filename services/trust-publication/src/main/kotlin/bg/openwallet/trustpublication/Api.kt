package bg.openwallet.trustpublication

import org.springframework.core.io.buffer.DataBufferLimitException
import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.web.reactive.function.BodyExtractors
import org.springframework.web.reactive.function.server.ServerRequest
import org.springframework.web.reactive.function.server.ServerResponse
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import tools.jackson.databind.node.ObjectNode
import java.net.InetAddress

class TrustPublicationHttpHandler(
    private val profile: CanonicalTrustProfile,
    private val context: RunContext,
    private val projections: TrustProjectionService,
    private val anchors: TrustedTimeAnchorService,
    private val refresh: TrustedTimeRefreshService,
    private val trustedRefreshProxy: InetAddress? = null,
) {
    init { anchors.bindFinalProjection(projections) }

    fun health(request: ServerRequest): Mono<ServerResponse> = guarded {
        requireRetrieval(request)
        projections.current()
        anchors.current()
        retrievalResponse(request, Jcs.encode(JSON.createObjectNode().put("status", "UP")), "application/json", "no-store")
    }

    fun projectionCurrent(request: ServerRequest): Mono<ServerResponse> = current(request, projections::current)
    fun timeCurrent(request: ServerRequest): Mono<ServerResponse> = current(request, anchors::current)
    fun projectionChain(request: ServerRequest): Mono<ServerResponse> = chain(request, projections::chainPage, false)
    fun timeChain(request: ServerRequest): Mono<ServerResponse> = chain(request, anchors::chainPage, false)
    fun projectionSuccessors(request: ServerRequest): Mono<ServerResponse> = chain(request, projections::chainPage, true)
    fun timeSuccessors(request: ServerRequest): Mono<ServerResponse> = chain(request, anchors::chainPage, true)

    fun refresh(request: ServerRequest): Mono<ServerResponse> = guarded {
        requireMethod(request, HttpMethod.POST)
        requireRestricted(request, allowBody = true)
        requireOrigin(request)
        if (request.pathVariable("run_id") != context.runId) throw TrustRefusal(RefusalCode.WRONG_RUN)
        if (request.headers().firstHeader(HttpHeaders.CONTENT_TYPE) != profile.refreshRequestMediaType) {
            throw TrustRefusal(RefusalCode.WRONG_CONTENT_TYPE)
        }
        val accept = request.headers().firstHeader(HttpHeaders.ACCEPT)
        if (accept != null && accept != profile.refreshResponseMediaType && accept != "*/*") throw TrustRefusal(RefusalCode.WRONG_ACCEPT)
        val source = refreshSource(request)
        DataBufferUtils.join(request.body(BodyExtractors.toDataBuffers()), 65_536)
            .map { buffer ->
                try {
                    val bytes = ByteArray(buffer.readableByteCount())
                    buffer.read(bytes)
                    bytes
                } finally {
                    DataBufferUtils.release(buffer)
                }
            }
            .publishOn(Schedulers.boundedElastic())
            .flatMap { bytes ->
                val proof = refresh.refresh(bytes, source)
                ServerResponse.ok().header(HttpHeaders.CONTENT_TYPE, profile.refreshResponseMediaType)
                    .header(HttpHeaders.CACHE_CONTROL, "no-store").bodyValue(proof.bytes())
            }.switchIfEmpty(Mono.defer { failureResponse(TrustRefusal(RefusalCode.WRONG_BODY)) }).onErrorResume(::failureResponse)
    }

    private fun refreshSource(request: ServerRequest): InetAddress? {
        val peer = request.remoteAddress().orElse(null)?.address
        if (trustedRefreshProxy == null || peer != trustedRefreshProxy) return peer
        // The configured proxy must replace this header with a single client IP.
        val forwarded = request.headers().header("X-Forwarded-For").singleOrNull()
            ?: throw TrustRefusal(RefusalCode.WRONG_BODY)
        return try {
            InetAddress.ofLiteral(forwarded)
        } catch (failure: IllegalArgumentException) {
            throw TrustRefusal(RefusalCode.WRONG_BODY, failure)
        }
    }

    private fun current(request: ServerRequest, getHead: () -> ProjectionHead): Mono<ServerResponse> = guarded {
        requireRetrieval(request)
        if (request.pathVariable("run_id") != context.runId) throw TrustRefusal(RefusalCode.WRONG_RUN)
        val bytes = getHead().compact.bytes()
        retrievalResponse(request, bytes, profile.currentResponseMediaType, profile.currentResponseCacheControl)
    }

    private fun chain(request: ServerRequest, action: (Long, Long) -> ObjectNode, successor: Boolean): Mono<ServerResponse> = guarded {
        requireRetrieval(request)
        if (request.pathVariable("run_id") != context.runId) throw TrustRefusal(RefusalCode.WRONG_RUN)
        val from = sequence(request.pathVariable(if (successor) "after_sequence" else "first_sequence"))
        if (successor && from == Long.MAX_VALUE) throw TrustRefusal(RefusalCode.WRONG_BODY)
        val first = if (successor) from + 1 else from
        val target = sequence(request.pathVariable("target_head_sequence"))
        retrievalResponse(request, Jcs.encode(action(first, target)), profile.chainResponseMediaType, "no-store")
    }

    private fun requireRetrieval(request: ServerRequest) {
        if (request.method() != HttpMethod.GET && request.method() != HttpMethod.HEAD) throw TrustRefusal(RefusalCode.WRONG_METHOD)
        requireRestricted(request, allowBody = false)
        requireOrigin(request)
    }

    private fun requireOrigin(request: ServerRequest) {
        val uri = request.uri()
        val requestPort = effectivePort(uri.scheme, uri.port)
        val expectedPort = effectivePort(profile.retrievalOrigin.scheme, profile.retrievalOrigin.port)
        if (!uri.scheme.equals(profile.retrievalOrigin.scheme, true) ||
            !uri.host.equals(profile.retrievalOrigin.host, true) ||
            requestPort != expectedPort) {
            throw TrustRefusal(RefusalCode.WRONG_ORIGIN)
        }
    }

    private fun effectivePort(scheme: String?, port: Int): Int = when {
        port > 0 -> port
        scheme.equals("https", true) -> 443
        scheme.equals("http", true) -> 80
        else -> -1
    }

    private fun sequence(value: String): Long =
        value.toLongOrNull()?.takeIf { it >= 0 && it.toString() == value } ?: throw TrustRefusal(RefusalCode.WRONG_BODY)

    private fun retrievalResponse(request: ServerRequest, bytes: ByteArray, mediaType: String, cacheControl: String): Mono<ServerResponse> {
        val response = ServerResponse.ok().header(HttpHeaders.CONTENT_TYPE, mediaType)
            .header(HttpHeaders.CACHE_CONTROL, cacheControl)
            .header(HttpHeaders.ETAG, "\"${sha256Hex(bytes)}\"").contentLength(bytes.size.toLong())
        return if (request.method() == HttpMethod.HEAD) response.build() else response.bodyValue(bytes)
    }

    private fun requireRestricted(request: ServerRequest, allowBody: Boolean) {
        if (request.uri().rawQuery != null || request.uri().rawFragment != null || request.cookies().isNotEmpty()) {
            throw TrustRefusal(RefusalCode.WRONG_BODY)
        }
        if (request.headers().asHttpHeaders().headerSet().any { header ->
                val lower = header.key.lowercase()
                lower == "authorization" || lower == "proxy-authorization" || lower == "x-api-key" ||
                    lower.endsWith("-authorization") || lower.endsWith("-credential") || lower.endsWith("-credentials") ||
                    lower == "x-business-id"
            }) throw TrustRefusal(RefusalCode.REQUEST_CREDENTIALS_PROHIBITED)
        if (!allowBody && (request.headers().contentLength().orElse(0L) != 0L ||
                request.headers().firstHeader(HttpHeaders.TRANSFER_ENCODING) != null)) throw TrustRefusal(RefusalCode.WRONG_BODY)
    }

    private fun requireMethod(request: ServerRequest, method: HttpMethod) {
        if (request.method() != method) throw TrustRefusal(RefusalCode.WRONG_METHOD)
    }

    private fun guarded(action: () -> Mono<ServerResponse>): Mono<ServerResponse> =
        Mono.defer { action() }
            .subscribeOn(Schedulers.boundedElastic())
            .onErrorResume(::failureResponse)

    private fun failureResponse(failure: Throwable): Mono<ServerResponse> = when (failure) {
        is TrustRefusal -> {
            val status = when (failure.code) {
                RefusalCode.WRONG_METHOD -> HttpStatus.METHOD_NOT_ALLOWED
                RefusalCode.ROUTE_ABSENT, RefusalCode.WRONG_RUN -> HttpStatus.NOT_FOUND
                RefusalCode.RECOVERY_CHAIN_INVALID, RefusalCode.SIGNER_UNAVAILABLE -> HttpStatus.SERVICE_UNAVAILABLE
                RefusalCode.REFRESH_CAPACITY -> HttpStatus.TOO_MANY_REQUESTS
                RefusalCode.REFRESH_REPLAY, RefusalCode.REFRESH_ROLLBACK, RefusalCode.REFRESH_FORK -> HttpStatus.CONFLICT
                else -> HttpStatus.FORBIDDEN
            }
            json(status, JSON.createObjectNode().put("code", failure.code.name).put("attributed_to", "SVC-TRUST")
                .put("retryable", failure.code == RefusalCode.REFRESH_CAPACITY))
        }
        is DataBufferLimitException -> json(HttpStatus.FORBIDDEN, JSON.createObjectNode().put("code", RefusalCode.WRONG_BODY.name)
            .put("attributed_to", "SVC-TRUST").put("retryable", false))
        else -> json(HttpStatus.INTERNAL_SERVER_ERROR, JSON.createObjectNode().put("code", "INTERNAL_FAILURE")
            .put("attributed_to", "UNATTRIBUTED_INTERNAL").put("retryable", false))
    }

    private fun json(status: HttpStatus, node: tools.jackson.databind.JsonNode, mediaType: String = "application/json"): Mono<ServerResponse> =
        ServerResponse.status(status).header(HttpHeaders.CONTENT_TYPE, mediaType).header(HttpHeaders.CACHE_CONTROL, "no-store")
            .bodyValue(Jcs.encode(node))
}
