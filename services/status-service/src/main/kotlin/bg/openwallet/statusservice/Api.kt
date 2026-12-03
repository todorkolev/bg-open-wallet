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
    private val finalReader: R2dbcFinalPublicationReader? = null,
    private val walletStatusLists: WalletStatusListService? = null,
    private val seal: PrivateOperationSeal? = null,
) {
    private fun hasQuery(request: ServerRequest): Boolean =
        runCatching { request.uri().rawQuery != null }.getOrDefault(false)

    private fun pidHead(target: Long? = null): PairSnapshotHead {
        val now = clock.instant()
        val teardown = plannedTeardown
        if (teardown != null && !now.isBefore(teardown)) {
            if (!now.isBefore(teardown.plus(Duration.ofDays(31)))) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            val final = chain.finalHeadOrNull() ?: run {
                try {
                    chain.resync()
                } catch (failure: RuntimeException) {
                    throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, failure)
                }
                chain.finalHeadOrNull()
            } ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            if (final.issuedAt != teardown || final.expiresAt != teardown.plus(Duration.ofDays(31)) ||
                (target != null && target != final.sequence)
            ) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            requireFinalPidObjects(final)
            return final
        }
        if (target == null || target >= chain.size()) runCatching { chain.resync() }
        val head = if (target != null) chain.currentOrNull() ?: throw StatusRefusal(RefusalCode.CHAIN_INVALID) else chain.current()
        if (teardown != null && !clock.instant().isBefore(teardown)) return pidHead(target)
        if (head.issuedAt > now) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
        return head
    }

    private fun requireFinalPidObjects(head: PairSnapshotHead) {
        val payload = compactPayload(head.compact.bytes()) ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        val seen = mutableSetOf<String>()
        for ((field, lane) in mapOf("pid_mdoc_lists" to "pid-mdoc", "pid_sd_jwt_vc_lists" to "pid-sd-jwt")) {
            val rows = payload[field]
            if (rows == null || !rows.isArray || rows.isEmpty) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            val prefix = "${issuer.trimEnd('/')}/$lane/v1/$runId/"
            for (row in rows) {
                val uri = row["uri"]?.asString()?.takeIf {
                    it.startsWith(prefix) && LIST_ID_PATTERN.matches(it.removePrefix(prefix)) && seen.add(it)
                } ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                val digest = row["compact_jws_sha256"]?.asString()
                    ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                val list = objectStore?.get(digest) ?: finalReader?.statusObject(uri)
                    ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                if (sha256Hex(list.bytes()) != digest) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            }
        }
    }

    private fun compactPayload(bytes: ByteArray): tools.jackson.databind.JsonNode? {
        val segments = bytes.toString(Charsets.US_ASCII).split('.')
        if (segments.size != 3) return null
        return runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull()
    }

    private fun pidReadError(failure: StatusRefusal, defaultStatus: Int): Mono<ServerResponse> {
        val status = when (failure.code) {
            RefusalCode.TEARDOWN_SEALED -> 410
            RefusalCode.SNAPSHOT_INCOMPLETE -> 503
            else -> defaultStatus
        }
        return ServerResponse.status(status).cacheControl(CacheControl.noStore()).build()
    }

    private fun requireStillServeable(head: PairSnapshotHead) {
        val now = clock.instant()
        if (plannedTeardown != null && !now.isBefore(plannedTeardown)) {
            if (head.issuedAt != plannedTeardown) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            if (!now.isBefore(head.expiresAt)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        }
    }

    fun current(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        if (hasQuery(request)) return ServerResponse.badRequest().build()
        return Mono.fromCallable {
            pidHead()
        }.subscribeOn(Schedulers.boundedElastic())
            .flatMap { head ->
                requireStillServeable(head)
                ServerResponse.ok()
                    .contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain-object.v1+jws"))
                    .cacheControl(CacheControl.noCache().mustRevalidate())
                    .bodyValue(head.compact.bytes())
            }
            .onErrorResume(StatusRefusal::class.java) { pidReadError(it, 503) }
    }

    fun chainPage(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        if (hasQuery(request)) return ServerResponse.badRequest().build()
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
        return Mono.fromCallable {
            val head = pidHead(target)
            head to Jcs.encode(chain.chainPage(first, target))
        }
            .subscribeOn(Schedulers.boundedElastic())
            .flatMap { (head, encoded) ->
                requireStillServeable(head)
                ServerResponse.ok()
                    .contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain.v1+jcs"))
                    .cacheControl(CacheControl.noCache().mustRevalidate())
                    .bodyValue(encoded)
            }
            .onErrorResume(StatusRefusal::class.java) { pidReadError(it, 400) }
            .onErrorResume(IllegalArgumentException::class.java) { ServerResponse.badRequest().build() }
    }

    fun successorsPage(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        if (hasQuery(request)) return ServerResponse.badRequest().build()
        val after = try {
            request.pathVariable("after_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        val target = try {
            request.pathVariable("target_head_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        return Mono.fromCallable {
            val head = pidHead(target)
            head to Jcs.encode(chain.successorsPage(after, target))
        }
            .subscribeOn(Schedulers.boundedElastic())
            .flatMap { (head, encoded) ->
                requireStillServeable(head)
                ServerResponse.ok()
                    .contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain.v1+jcs"))
                    .cacheControl(CacheControl.noCache().mustRevalidate())
                    .bodyValue(encoded)
            }
            .onErrorResume(StatusRefusal::class.java) { pidReadError(it, 400) }
            .onErrorResume(IllegalArgumentException::class.java) { ServerResponse.badRequest().build() }
    }

    fun pidStatusList(request: ServerRequest, kind: String): Mono<ServerResponse> {
        if (request.uri().rawQuery != null) return ServerResponse.notFound().build()
        val pathRunId = request.pathVariable("run_id")
        val listId = request.pathVariable("list_id")
        if (pathRunId != runId || !LIST_ID_PATTERN.matches(listId)) {
            return ServerResponse.notFound().build()
        }
        val store = objectStore
        if (store == null && finalReader == null) return ServerResponse.notFound().build()
        val field = when (kind) {
            "pid-mdoc" -> "pid_mdoc_lists"
            "pid-sd-jwt" -> "pid_sd_jwt_vc_lists"
            else -> return ServerResponse.notFound().build()
        }
        val uri = "${issuer.trimEnd('/')}/$kind/v1/$runId/$listId"
        return Mono.fromCallable {
            val head = pidHead()
            val isFinal = plannedTeardown == head.issuedAt || chain.finalHeadOrNull()?.sequence == head.sequence
            val digest = digestInHead(head, field, uri) ?: return@fromCallable null
            val stored = store?.get(digest)
                ?: (if (isFinal) finalReader?.statusObject(uri) else null)
                ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            val bytes = stored.bytes()
            if (sha256Hex(bytes) != digest) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            val responseNow = clock.instant()
            val maxAge = remainingCacheSeconds(bytes, responseNow, isFinal)
            Triple(head, bytes, maxAge)
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { (head, bytes, maxAge) ->
            requireStillServeable(head)
            val cache = if (maxAge >= 1L) CacheControl.maxAge(maxAge, TimeUnit.SECONDS).cachePublic().mustRevalidate()
            else CacheControl.noStore()
            ServerResponse.ok()
                .contentType(MediaType.parseMediaType("application/statuslist+jwt"))
                .cacheControl(cache)
                .bodyValue(bytes)
        }.switchIfEmpty(ServerResponse.notFound().build())
            .onErrorResume(StatusRefusal::class.java) { failure ->
                val status = if (failure.code == RefusalCode.TEARDOWN_SEALED) 410 else 503
                ServerResponse.status(status).cacheControl(CacheControl.noStore()).build()
            }
    }

    fun walletStatusList(request: ServerRequest, type: StatusListType): Mono<ServerResponse> {
        if (request.uri().rawQuery != null) return ServerResponse.notFound().build()
        val pathRunId = request.pathVariable("run_id")
        val listId = request.pathVariable("list_id")
        if (pathRunId != runId || !LIST_ID_PATTERN.matches(listId)) {
            return ServerResponse.notFound().build()
        }
        val lane = when (type) {
            StatusListType.WIA_CLIENT_STATUS -> "wia"
            StatusListType.KA_KEY_STORAGE_STATUS -> "ka"
            else -> return ServerResponse.notFound().build()
        }
        val uri = "${issuer.trimEnd('/')}/$lane/v1/$runId/$listId"
        return Mono.fromCallable {
            val now = clock.instant()
            val sealedNow = seal?.isOpen() == false || (plannedTeardown != null && !now.isBefore(plannedTeardown))
            if (sealedNow) {
                val tombstone = if (walletStatusLists != null) walletStatusLists.loadFinalTombstone(type, uri)
                    else finalReader?.statusObject(uri)
                if (tombstone == null) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                val bytes = tombstone.bytes()
                val maxAge = remainingCacheSeconds(bytes, clock.instant(), isFinal = true)
                return@fromCallable bytes to maxAge
            }
            val service = walletStatusLists ?: throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
            val published = service.publish(type, uri, listId, now) ?: return@fromCallable null
            val bytes = published.compact.bytes()
            val responseNow = clock.instant()
            if (plannedTeardown != null && !responseNow.isBefore(plannedTeardown)) {
                throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            }
            val maxAge = remainingCacheSeconds(bytes, responseNow, isFinal = false)
            bytes to maxAge
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { (bytes, maxAge) ->
            val cache = if (maxAge >= 1L) CacheControl.maxAge(maxAge, TimeUnit.SECONDS).cachePublic().mustRevalidate()
            else CacheControl.noStore()
            ServerResponse.ok()
                .contentType(MediaType.parseMediaType("application/statuslist+jwt"))
                .cacheControl(cache)
                .bodyValue(bytes)
        }.switchIfEmpty(ServerResponse.notFound().build())
            .onErrorResume(StatusRefusal::class.java) { failure ->
                val status = if (failure.code == RefusalCode.TEARDOWN_SEALED) 410 else 503
                ServerResponse.status(status).cacheControl(CacheControl.noStore()).build()
            }
    }

    private fun digestInHead(head: PairSnapshotHead, field: String, uri: String): String? {
        val payload = compactPayload(head.compact.bytes()) ?: return null
        val rows = payload[field] ?: return null
        if (!rows.isArray) return null
        for (row in rows) {
            if (row["uri"]?.asString() == uri) return row["compact_jws_sha256"]?.asString()
        }
        return null
    }

    private fun remainingCacheSeconds(compactBytes: ByteArray, now: Instant, isFinal: Boolean): Long {
        val segments = compactBytes.toString(Charsets.US_ASCII).split('.')
        if (segments.size != 3) return 0L
        val payload = runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull() ?: return 0L
        val iat = payload["iat"]?.takeIf { it.isIntegralNumber }?.asLong() ?: return 0L
        val exp = payload["exp"]?.takeIf { it.isIntegralNumber }?.asLong() ?: return 0L
        val ttl = payload["ttl"]?.takeIf { it.isIntegralNumber }?.asLong() ?: STATUS_TTL_SECONDS
        val expDeadline = Instant.ofEpochSecond(exp)
        if (!now.isBefore(expDeadline)) {
            if (isFinal) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        }
        if (isFinal) {
            return minOf(ttl, Duration.between(now, expDeadline).seconds).coerceAtLeast(0L)
        }
        val ttlDeadline = Instant.ofEpochSecond(iat).plusSeconds(ttl)
        var effectiveDeadline = minOf(ttlDeadline, expDeadline)
        plannedTeardown?.let { effectiveDeadline = minOf(effectiveDeadline, it) }
        return Duration.between(now, effectiveDeadline).seconds.coerceAtLeast(0L)
    }

    private companion object {
        val LIST_ID_PATTERN = Regex("^[A-Za-z0-9_-]{1,128}$")
    }
}
