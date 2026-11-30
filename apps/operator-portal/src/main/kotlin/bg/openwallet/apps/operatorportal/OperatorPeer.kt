package bg.openwallet.apps.operatorportal

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Flow
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

private const val MAX_PEER_RESPONSE = 512_000
private val peerTimeout = Duration.ofSeconds(5)

internal data class OperatorPeerResponse(val status: Int, val json: JsonObject)

internal class OperatorRequests {
    private val inFlight = mutableSetOf<CompletableFuture<*>>()
    private var closed = false

    @Synchronized
    fun <T> start(operation: () -> CompletableFuture<T>): CompletableFuture<T> {
        if (closed) throw OperatorRefusal("SESSION_REFUSED", 401)
        return operation().also { inFlight.add(it) }
    }

    @Synchronized
    fun finish(operation: CompletableFuture<*>) {
        inFlight.remove(operation)
    }

    @Synchronized
    fun close() {
        closed = true
        inFlight.forEach { it.cancel(true) }
        inFlight.clear()
    }
}

internal class OperatorPeer(
    tls: SSLContext = SSLContext.getDefault(),
) : AutoCloseable {
    private val client = HttpClient.newBuilder()
        .sslContext(tls).sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
        .connectTimeout(peerTimeout).followRedirects(HttpClient.Redirect.NEVER).build()

    override fun close() {
        client.close()
    }

    fun request(
        uri: URI,
        headers: Map<String, String> = emptyMap(),
        body: String? = null,
        media: String = "application/json",
        requests: OperatorRequests = OperatorRequests(),
    ): OperatorPeerResponse {
        val builder = HttpRequest.newBuilder(uri).timeout(peerTimeout)
            .header("Accept", "application/json").header("Cache-Control", "no-store")
        headers.forEach(builder::header)
        if (body != null) builder.header("Content-Type", media).POST(HttpRequest.BodyPublishers.ofString(body))
        val request = builder.build()
        val pending = requests.start { client.sendAsync(request) { BoundedBody() } }
        val received = try {
            pending.get(peerTimeout.seconds, TimeUnit.SECONDS)
        } catch (failure: Exception) {
            pending.cancel(true)
            if (failure is InterruptedException) Thread.currentThread().interrupt()
            throw failure
        } finally {
            requests.finish(pending)
        }
        val status = received.statusCode()
        require(status in 200..299 || status in 400..499)
        val type = received.headers().firstValue("Content-Type").orElse("").substringBefore(';').trim().lowercase()
        if (status in 400..499 && received.body().isEmpty()) return OperatorPeerResponse(status, emptyMap())
        require(type == "application/json" || type.startsWith("application/") && type.endsWith("+json"))
        return OperatorPeerResponse(status, parseJson(received.body()))
    }
}

private class BoundedBody : HttpResponse.BodySubscriber<ByteArray> {
    private val future = CompletableFuture<ByteArray>()
    private val bytes = ByteArrayOutputStream()
    private lateinit var stream: Flow.Subscription

    override fun getBody() = future

    override fun onSubscribe(subscription: Flow.Subscription) {
        stream = subscription
        stream.request(Long.MAX_VALUE)
    }

    override fun onNext(items: List<ByteBuffer>) {
        for (item in items) {
            if (item.remaining() > MAX_PEER_RESPONSE - bytes.size()) {
                stream.cancel()
                future.completeExceptionally(IOException("Peer response exceeds the size limit"))
                return
            }
            bytes.write(ByteArray(item.remaining()).also { item.get(it) })
        }
    }

    override fun onError(throwable: Throwable) {
        future.completeExceptionally(throwable)
    }

    override fun onComplete() {
        future.complete(bytes.toByteArray())
    }
}
