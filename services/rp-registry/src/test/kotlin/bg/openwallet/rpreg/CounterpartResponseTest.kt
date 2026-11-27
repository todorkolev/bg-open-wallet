package bg.openwallet.rpreg

import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal fun boundedCounterpartResponses() {
    val limit = 1_048_576
    val releaseBody = CountDownLatch(1)
    val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    Executors.newVirtualThreadPerTaskExecutor().use { executor ->
        server.executor = executor
        server.createContext("/") { exchange ->
            exchange.use {
                exchange.requestBody.readAllBytes()
                val path = exchange.requestURI.path
                exchange.sendResponseHeaders(if (path == "/error") 503 else 200, 0)
                val body = exchange.responseBody
                if (path != "/error") {
                    val chunk = ByteArray(8192) { 0x20 }
                    repeat(limit / chunk.size) { body.write(chunk) }
                    if (path == "/exact") return@createContext
                    body.write(0x20)
                }
                body.flush()
                check(releaseBody.await(10, TimeUnit.SECONDS))
            }
        }
        server.start()
        try {
            HttpClient.newHttpClient().use { client ->
                val refusal = RefusalCode.SIGNER_UNAVAILABLE
                fun post(path: String) = postJcs(URI("http://127.0.0.1:${server.address.port}$path"), byteArrayOf(), client, refusal)
                check(post("/exact").size == limit)
                for (path in listOf("/oversize", "/error")) {
                    val call = executor.submit<Throwable?> { runCatching { post(path) }.exceptionOrNull() }
                    // The peer is still holding the chunked response open when the refusal arrives.
                    val failure = call.get(5, TimeUnit.SECONDS) as? RegistryRefusal
                    check(failure?.code == refusal)
                }
            }
        } finally {
            releaseBody.countDown()
            server.stop(0)
        }
    }
}
