package bg.openwallet.statusservice

import org.springframework.http.CacheControl
import org.springframework.http.MediaType
import org.springframework.web.reactive.function.server.ServerRequest
import org.springframework.web.reactive.function.server.ServerResponse
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.TimeUnit

class StatusHttpHandler(
    private val chain: PairSnapshotChain,
    private val runId: String,
    private val objectStore: PublishedObjectStore? = null,
    private val issuer: String = "https://status.bg-open-wallet.test",
    private val clock: Clock = Clock.systemUTC(),
    private val plannedTeardown: Instant? = null,
) {
    fun current(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        return try {
            ServerResponse.ok().contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain-object.v1+jws"))
                .cacheControl(CacheControl.noCache().mustRevalidate())
                .bodyValue(chain.current().compact.bytes())
        } catch (_: StatusRefusal) { ServerResponse.status(503).build() }
    }

    fun chainPage(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        val first = try {
            request.pathVariable("first_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        val target = try {
            request.pathVariable("target_head_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        return Mono.fromCallable { Jcs.encode(chain.chainPage(first, target)) }
            .subscribeOn(Schedulers.boundedElastic())
            .flatMap { encoded ->
                ServerResponse.ok()
                    .contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain.v1+jcs"))
                    .cacheControl(CacheControl.noCache().mustRevalidate())
                    .bodyValue(encoded)
            }
            .onErrorResume(StatusRefusal::class.java) { ServerResponse.badRequest().build() }
            .onErrorResume(IllegalArgumentException::class.java) { ServerResponse.badRequest().build() }
    }

    fun pidStatusList(request: ServerRequest, kind: String): Mono<ServerResponse> {
        if (request.uri().rawQuery != null) return ServerResponse.notFound().build()
        val pathRunId = request.pathVariable("run_id")
        val listId = request.pathVariable("list_id")
        if (pathRunId != runId || !LIST_ID_PATTERN.matches(listId)) {
            return ServerResponse.notFound().build()
        }
        val store = objectStore ?: return ServerResponse.notFound().build()
        val field = when (kind) {
            "pid-mdoc" -> "pid_mdoc_lists"
            "pid-sd-jwt" -> "pid_sd_jwt_vc_lists"
            else -> return ServerResponse.notFound().build()
        }
        val uri = "${issuer.trimEnd('/')}/$kind/v1/$runId/$listId"
        return Mono.fromCallable {
            var digest = digestInCurrentHead(field, uri)
            if (digest == null) {
                runCatching { chain.resync() }
                digest = digestInCurrentHead(field, uri)
            }
            if (digest == null) return@fromCallable null
            val stored = store.get(digest) ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            val bytes = stored.bytes()
            if (sha256Hex(bytes) != digest) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            val maxAge = remainingCacheSeconds(bytes, clock.instant())
            bytes to maxAge
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { (bytes, maxAge) ->
            val cache = if (maxAge >= 1L) CacheControl.maxAge(maxAge, TimeUnit.SECONDS).cachePublic()
            else CacheControl.noStore()
            ServerResponse.ok()
                .contentType(MediaType.parseMediaType("application/statuslist+jwt"))
                .cacheControl(cache)
                .bodyValue(bytes)
        }.switchIfEmpty(ServerResponse.notFound().build())
            .onErrorResume(StatusRefusal::class.java) {
                ServerResponse.status(503).cacheControl(CacheControl.noStore()).build()
            }
    }

    private fun digestInCurrentHead(field: String, uri: String): String? {
        val head = chain.currentOrNull() ?: return null
        val segments = head.compact.bytes().toString(Charsets.US_ASCII).split('.')
        if (segments.size != 3) return null
        val payload = runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull() ?: return null
        val rows = payload[field] ?: return null
        if (!rows.isArray) return null
        for (row in rows) {
            if (row["uri"]?.asString() == uri) return row["compact_jws_sha256"]?.asString()
        }
        return null
    }

    private fun remainingCacheSeconds(compactBytes: ByteArray, now: Instant): Long {
        val segments = compactBytes.toString(Charsets.US_ASCII).split('.')
        if (segments.size != 3) return 0L
        val payload = runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull() ?: return 0L
        val iat = payload["iat"]?.takeIf { it.isIntegralNumber }?.asLong() ?: return 0L
        val exp = payload["exp"]?.takeIf { it.isIntegralNumber }?.asLong() ?: return 0L
        val ttl = payload["ttl"]?.takeIf { it.isIntegralNumber }?.asLong() ?: STATUS_TTL_SECONDS
        val ttlDeadline = Instant.ofEpochSecond(iat).plusSeconds(ttl)
        val expDeadline = Instant.ofEpochSecond(exp)
        var effectiveDeadline = minOf(ttlDeadline, expDeadline)
        plannedTeardown?.let { effectiveDeadline = minOf(effectiveDeadline, it) }
        return Duration.between(now, effectiveDeadline).seconds.coerceAtLeast(0L)
    }

    private companion object {
        val LIST_ID_PATTERN = Regex("^[A-Za-z0-9_-]{1,128}$")
    }
}
