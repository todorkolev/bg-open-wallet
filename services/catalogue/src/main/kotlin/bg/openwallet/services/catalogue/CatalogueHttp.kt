package bg.openwallet.services.catalogue

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpHandler
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

/** Read-only publication for a workload-authenticated catalogue listener. */
class CatalogueReadApi(private val publication: CataloguePublication) : HttpHandler {
    override fun handle(exchange: HttpExchange) {
        exchange.use {
            val path = exchange.requestURI.rawPath
            val reference = path.removePrefix("/snapshots/").takeIf { it != path && hexDigest.matches(it) }
            val release = path.removePrefix("/catalogue/v1/releases/").takeIf {
                it != path && (hexDigest.matches(it) || it.matches(Regex("[1-9][0-9]{0,15}")))
            }
            val manifestDigest = path.removePrefix("/catalogue/v1/releases/by-digest/").takeIf {
                it != path && hexDigest.matches(it)
            }
            if (exchange.requestMethod != "GET" || exchange.requestURI.rawQuery != null ||
                path != "/snapshots/current" && reference == null && release == null && manifestDigest == null) {
                exchange.sendResponseHeaders(404, -1)
                return
            }
            if (exchange.requestHeaders.containsKey("Authorization") || exchange.requestHeaders.containsKey("DPoP") ||
                exchange.requestHeaders.containsKey("Transfer-Encoding") ||
                exchange.requestHeaders["Content-Length"]?.any { it != "0" } == true) {
                exchange.sendResponseHeaders(400, -1)
                return
            }
            val (status, bytes) = try {
                val envelope = when {
                    manifestDigest != null -> publication.readHistoricalByManifestDigest(manifestDigest)
                    release != null -> publication.readHistorical(release)
                    else -> publication.read(reference)
                }
                200 to CataloguePublication.encode(envelope)
            } catch (failure: CatalogueRefusal) {
                val status = when (failure.reason) {
                    CatalogueReason.UNKNOWN, CatalogueReason.MISSING -> 404
                    CatalogueReason.EXPIRED, CatalogueReason.SUPERSEDED, CatalogueReason.WITHDRAWN -> 410
                    else -> 503
                }
                status to """{"error":"${failure.reason.name}"}""".toByteArray(Charsets.US_ASCII)
            } catch (_: IOException) {
                503 to """{"error":"CATALOGUE_STORE_UNAVAILABLE"}""".toByteArray(Charsets.US_ASCII)
            }
            exchange.responseHeaders.set("Content-Type", "application/json")
            exchange.responseHeaders.set("Cache-Control", "no-store")
            exchange.sendResponseHeaders(status, bytes.size.toLong())
            exchange.responseBody.write(bytes)
        }
    }
}

class HttpsCatalogueFixtureSource(private val client: HttpClient) : CatalogueFixtureSource {
    init { require(client.followRedirects() == HttpClient.Redirect.NEVER && client.connectTimeout().isPresent) }

    override fun read(uri: URI): ByteArray {
        if (uri.host != "catalogue.fixture.bg-open-wallet.test" || !syntheticHttpsEndpoint(uri.toString())) {
            refuse(CatalogueReason.SOURCE_NOT_ALLOWED)
        }
        val timeout = Duration.ofSeconds(5)
        val deadline = System.nanoTime() + timeout.toNanos()
        val request = HttpRequest.newBuilder(uri).timeout(timeout).GET().build()
        val response = client.send(request, HttpResponse.BodyHandlers.ofInputStream())
        return response.body().use { body ->
            if (response.statusCode() != 200) refuse(CatalogueReason.SOURCE_NOT_ALLOWED)
            val guard = bodyReadTimeouts.schedule({ runCatching { body.close() } },
                maxOf(0L, deadline - System.nanoTime()), java.util.concurrent.TimeUnit.NANOSECONDS)
            try {
                val bytes = body.readNBytes(MAX_STORED_BYTES.toInt() + 1)
                if (System.nanoTime() - deadline >= 0) throw java.net.http.HttpTimeoutException("catalogue response timed out")
                bytes
            } finally {
                guard.cancel(false)
            }
        }
    }

    private companion object {
        val bodyReadTimeouts = java.util.concurrent.ScheduledThreadPoolExecutor(1) { task ->
            Thread.ofPlatform().daemon().name("catalogue-body-timeout").unstarted(task)
        }.apply { removeOnCancelPolicy = true }
    }
}
