package bg.openwallet.pidprovider

import org.springframework.core.io.buffer.DataBuffer
import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.http.server.reactive.ServerHttpRequest
import org.springframework.http.server.reactive.ServerHttpRequestDecorator
import reactor.core.publisher.Flux
import reactor.core.publisher.Mono
import java.io.ByteArrayOutputStream
import java.net.URLDecoder

/** The exact header envelope a padded proof-of-age cover request must present. */
internal enum class CoverEnvelope(
    val contentType: String,
    val exactBytes: Int,
    val headerNames: List<String>,
    val h2HeaderNames: List<String>,
) {
    POA_REFRESH(
        MediaType.APPLICATION_FORM_URLENCODED_VALUE,
        CanonicalPidProfile.poaRefreshRequestBytes,
        CanonicalPidProfile.poaRefreshRequestHeaderNames,
        CanonicalPidProfile.poaRefreshRequestH2HeaderNames,
    ),
    POA_GRANT(
        "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
        CanonicalPidProfile.poaGrantRequestBytes,
        CanonicalPidProfile.poaGrantRequestHeaderNames,
        CanonicalPidProfile.poaGrantRequestH2HeaderNames,
    ),
}

internal val PID_H2_WIRE_HEADER_ORDER_ATTR: io.netty.util.AttributeKey<List<String>> =
    io.netty.util.AttributeKey.valueOf("bgow.pid.h2.wireHeaderOrder")
private val PID_H2_STREAM_HEADER_ORDER_ATTR: io.netty.util.AttributeKey<java.util.concurrent.ConcurrentHashMap<Int, List<String>>> =
    io.netty.util.AttributeKey.valueOf("bgow.pid.h2.streamHeaderOrders")

private val H2_CONNECTION_PREFACE: ByteArray = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII)
private const val MAX_H2_SPY_BUFFER_BYTES = 262_144

private class PidH2WireHeaderOrderSpy : io.netty.channel.ChannelInboundHandlerAdapter() {
    private var prefaceMatched = 0
    private var failed = false
    private var frameReader: io.netty.handler.codec.http2.DefaultHttp2FrameReader? = null
    private var spyBuffer: io.netty.buffer.ByteBuf? = null

    private fun releaseResources() {
        spyBuffer?.let { if (it.refCnt() > 0) it.release() }
        spyBuffer = null
        frameReader?.close()
        frameReader = null
    }

    override fun channelRead(ctx: io.netty.channel.ChannelHandlerContext, msg: Any) {
        if (!failed && msg is io.netty.buffer.ByteBuf && msg.isReadable) {
            val dup = msg.duplicate()
            if (prefaceMatched < H2_CONNECTION_PREFACE.size) {
                while (prefaceMatched < H2_CONNECTION_PREFACE.size && dup.isReadable) {
                    if (dup.readByte() != H2_CONNECTION_PREFACE[prefaceMatched]) {
                        // Not HTTP/2 (e.g. HTTP/1.1): remove spy immediately with zero overhead.
                        releaseResources()
                        if (ctx.pipeline().context(this) != null) ctx.pipeline().remove(this)
                        ctx.fireChannelRead(msg)
                        return
                    }
                    prefaceMatched++
                }
            }
            if (prefaceMatched == H2_CONNECTION_PREFACE.size && dup.isReadable) {
                try {
                    val orders = ctx.channel().attr(PID_H2_STREAM_HEADER_ORDER_ATTR).get()
                        ?: java.util.concurrent.ConcurrentHashMap<Int, List<String>>().also {
                            ctx.channel().attr(PID_H2_STREAM_HEADER_ORDER_ATTR).set(it)
                        }
                    val reader = frameReader ?: io.netty.handler.codec.http2.DefaultHttp2FrameReader(false).also { frameReader = it }
                    val buf = spyBuffer ?: ctx.alloc().buffer(minOf(dup.readableBytes(), 4096)).also { spyBuffer = it }
                    if (buf.readableBytes() + dup.readableBytes() > MAX_H2_SPY_BUFFER_BYTES) {
                        failed = true
                        releaseResources()
                    } else {
                        buf.writeBytes(dup)
                        val listener = object : io.netty.handler.codec.http2.Http2FrameAdapter() {
                            override fun onHeadersRead(
                                lCtx: io.netty.channel.ChannelHandlerContext,
                                streamId: Int,
                                headers: io.netty.handler.codec.http2.Http2Headers,
                                padding: Int,
                                endStream: Boolean,
                            ) {
                                orders.putIfAbsent(streamId, headers.map { it.key.toString().lowercase() })
                            }

                            override fun onHeadersRead(
                                lCtx: io.netty.channel.ChannelHandlerContext,
                                streamId: Int,
                                headers: io.netty.handler.codec.http2.Http2Headers,
                                streamDependency: Int,
                                weight: Short,
                                exclusive: Boolean,
                                padding: Int,
                                endStream: Boolean,
                            ) {
                                orders.putIfAbsent(streamId, headers.map { it.key.toString().lowercase() })
                            }
                        }
                        reader.readFrame(ctx, buf, listener)
                        buf.discardSomeReadBytes()
                    }
                } catch (_: Throwable) {
                    failed = true
                    releaseResources()
                }
            }
        }
        ctx.fireChannelRead(msg)
    }

    override fun channelInactive(ctx: io.netty.channel.ChannelHandlerContext) {
        ctx.channel().attr(PID_H2_STREAM_HEADER_ORDER_ATTR).get()?.clear()
        releaseResources()
        ctx.fireChannelInactive()
    }

    override fun handlerRemoved(ctx: io.netty.channel.ChannelHandlerContext) {
        releaseResources()
    }
}

internal fun installPidH2HeaderOrderRecorder(
    httpServer: reactor.netty.http.server.HttpServer,
): reactor.netty.http.server.HttpServer {
    val protocols = if (httpServer.configuration().isSecure) {
        arrayOf(reactor.netty.http.HttpProtocol.HTTP11, reactor.netty.http.HttpProtocol.H2)
    } else {
        arrayOf(reactor.netty.http.HttpProtocol.HTTP11, reactor.netty.http.HttpProtocol.H2C)
    }
    return httpServer.protocol(*protocols).doOnChannelInit { _, channel, _ ->
        val pipeline = channel.pipeline()
        if (pipeline.get("bgowPidH2WireHeaderOrderSpy") != null) return@doOnChannelInit
        val sslCtx = pipeline.context(io.netty.handler.ssl.SslHandler::class.java)
        if (sslCtx != null) {
            pipeline.addAfter(sslCtx.name(), "bgowPidH2WireHeaderOrderSpy", PidH2WireHeaderOrderSpy())
        } else {
            pipeline.addFirst("bgowPidH2WireHeaderOrderSpy", PidH2WireHeaderOrderSpy())
        }
    }
}

/** A request body read up to a fixed bound; [oversized] means bytes beyond the bound were seen and discarded. */
internal class BoundedBody(val prefix: ByteArray, val oversized: Boolean)

/**
 * The single classifier for padded proof-of-age cover traffic on shared endpoints. A request belongs to the cover
 * route — and is therefore answered with a padded, release-timed error instead of a plain OAuth error — when either
 * its headers or its (bounded) body carry any proof-of-age refresh signal. Once classified, the request must present
 * the exact [CoverEnvelope]; anything else fails closed as `WRONG_HEADER`/`WRONG_BODY` inside the cover.
 */
internal object CoverRequestClassifier {
    private const val PAD_CODING = "bgow-pad-v1"
    private val PAD_MAGIC = "BGOWPAD1".toByteArray(Charsets.US_ASCII)

    enum class TokenRoute { POA_REFRESH_COVER, ORDINARY }

    /** Header-only signal, available before the body is read so even body-read failures stay inside the cover. */
    fun hasCoverTransportSignal(headers: HttpHeaders): Boolean =
        listOf(HttpHeaders.CONTENT_ENCODING, HttpHeaders.ACCEPT_ENCODING).any { name ->
            headers[name].orEmpty().any { header ->
                header.split(',').any { it.substringBefore(';').trim().equals(PAD_CODING, ignoreCase = true) }
            }
        } || headers[HttpHeaders.CONTENT_LENGTH]?.singleOrNull()?.toIntOrNull() == CanonicalPidProfile.poaRefreshRequestBytes

    fun tokenRoute(headerSignal: Boolean, body: BoundedBody): TokenRoute =
        if (headerSignal || looksLikePoaRefresh(body)) TokenRoute.POA_REFRESH_COVER else TokenRoute.ORDINARY

    /** Canonical padded length, the pad magic prefix, or a form `grant_type=refresh_token` / proof-of-age scope. */
    private fun looksLikePoaRefresh(body: BoundedBody): Boolean {
        val bytes = body.prefix
        if (!body.oversized && bytes.size == CanonicalPidProfile.poaRefreshRequestBytes) return true
        if (bytes.size >= PAD_MAGIC.size && bytes.copyOfRange(0, PAD_MAGIC.size).contentEquals(PAD_MAGIC)) return true
        return bytes.toString(Charsets.US_ASCII).split('&').any { parameter ->
            val key = formDecode(parameter.substringBefore('='))
            val value = formDecode(parameter.substringAfter('=', ""))
            (key == "grant_type" && value == "refresh_token") ||
                (key == "scope" && value?.split(' ')?.contains(CanonicalPidProfile.proofOfAgeScope) == true)
        }
    }

    fun requireEnvelope(request: ServerHttpRequest, envelope: CoverEnvelope) {
        val headers = request.headers
        val h2WireHeaders = h2WireHeaderNames(request)
        val (presented, expected) = if (h2WireHeaders != null) {
            val visible = headers.headerNames().mapTo(HashSet()) { it.lowercase() }
            h2WireHeaders.filter { it.startsWith(':') || it in visible } to envelope.h2HeaderNames
        } else {
            orderedHeaderNames(request) to envelope.headerNames
        }
        val dpopIndex = expected.indexOf("dpop")
        if (dpopIndex >= 0 && "dpop" !in presented && presented.size == expected.size - 1) {
            val withDpop = presented.toMutableList().apply { add(dpopIndex, "dpop") }
            if (withDpop == expected) {
                throw ProtocolFailure(FailureReason.WRONG_HEADER, "invalid_dpop_proof")
            }
        }
        fun exact(name: String): String? = headers[name]?.singleOrNull()
        if (request.method.name() != "POST" || request.uri.rawQuery != null || presented != expected ||
            exact(HttpHeaders.CONTENT_TYPE) != envelope.contentType ||
            exact(HttpHeaders.CONTENT_ENCODING) != PAD_CODING ||
            exact(HttpHeaders.ACCEPT_ENCODING) != PAD_CODING ||
            exact(HttpHeaders.CACHE_CONTROL) != "no-store" ||
            exact(HttpHeaders.CONTENT_LENGTH)?.toIntOrNull() != envelope.exactBytes ||
            headers[HttpHeaders.COOKIE] != null ||
            headers[HttpHeaders.TRANSFER_ENCODING] != null) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
    }

    private fun h2WireHeaderNames(request: ServerHttpRequest): List<String>? {
        val native = runCatching { ServerHttpRequestDecorator.getNativeRequest<Any>(request) }.getOrNull() as? reactor.netty.http.server.HttpServerRequest
            ?: return null
        var recorded: List<String>? = null
        native.withConnection { connection ->
            val ch = connection.channel()
            recorded = ch.attr(PID_H2_WIRE_HEADER_ORDER_ATTR).get()
            if (recorded == null && ch is io.netty.handler.codec.http2.Http2StreamChannel) {
                recorded = ch.parent()?.attr(PID_H2_STREAM_HEADER_ORDER_ATTR)?.get()?.remove(ch.stream().id())
                    ?.also { ch.attr(PID_H2_WIRE_HEADER_ORDER_ATTR).set(it) }
            }
        }
        return recorded
    }

    private fun orderedHeaderNames(request: ServerHttpRequest): List<String> {
        val native = runCatching { ServerHttpRequestDecorator.getNativeRequest<Any>(request) }.getOrNull() as? reactor.netty.http.server.HttpServerRequest
        if (native != null) {
            val visible = request.headers.headerNames().mapTo(HashSet()) { it.lowercase() }
            return native.requestHeaders().mapNotNull { entry ->
                val name = entry.key.lowercase()
                name.takeIf { it in visible }
            }
        }
        return buildList {
            request.headers.forEach { name, values ->
                repeat(values.size) { add(name.lowercase()) }
            }
        }
    }

    /**
     * Streams at most [maximumBytes] of [body], releasing every buffer, and stops reading once the bound is exceeded,
     * so an oversized cover candidate is classified from its prefix without buffering the remainder.
     */
    fun readBounded(body: Flux<DataBuffer>, maximumBytes: Int): Mono<BoundedBody> = Mono.defer {
        val prefix = ByteArrayOutputStream()
        var oversized = false
        body.takeWhile { !oversized }
            .doOnNext { buffer ->
                try {
                    val remaining = maximumBytes - prefix.size()
                    val readable = buffer.readableByteCount()
                    oversized = readable > remaining
                    val count = minOf(readable, remaining)
                    if (count > 0) prefix.write(ByteArray(count).also(buffer::read))
                } finally {
                    DataBufferUtils.release(buffer)
                }
            }
            .doOnDiscard(DataBuffer::class.java, DataBufferUtils::release)
            .then(Mono.fromCallable { BoundedBody(prefix.toByteArray(), oversized) })
            .onErrorMap { failure -> failure as? ProtocolFailure ?: ProtocolFailure(FailureReason.WRONG_BODY) }
    }

    private fun formDecode(value: String): String? = runCatching { URLDecoder.decode(value, Charsets.UTF_8) }.getOrNull()
}
